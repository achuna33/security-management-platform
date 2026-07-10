import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Button, Card, Descriptions, Typography, message } from 'antd';
import { UploadOutlined } from '@ant-design/icons';
import { get } from '../../utils/api';
import {
  fetchLicenseStatus,
  formatLicenseUploadError,
  uploadLicenseFile,
  type LicenseStatus,
} from '../../utils/license';
import { getStoredUser } from '../../utils/authz';

const { Text, Paragraph } = Typography;
const LICENSE_FILE_ACCEPT = '.lic,.json,application/json,text/plain';

const LicenseSettings: React.FC = () => {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [status, setStatus] = useState<LicenseStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [uploading, setUploading] = useState(false);

  const isSuperAdmin = () => {
    const role = (getStoredUser().role || '').toLowerCase();
    return role === 'super_admin';
  };

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const s = await get<LicenseStatus>('/api/license/current');
      setStatus(s);
    } catch {
      const fallback = await fetchLicenseStatus();
      setStatus(fallback);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const openFilePicker = () => {
    if (!isSuperAdmin()) {
      message.warning('仅超级管理员可更换授权文件');
      return;
    }
    fileInputRef.current?.click();
  };

  const handleFileChange = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    setUploading(true);
    try {
      const { ok, body } = await uploadLicenseFile(file, {
        token: localStorage.getItem('token'),
      });
      if (ok) {
        message.success('授权已更新');
        await load();
      } else {
        message.error(formatLicenseUploadError(body));
      }
    } catch {
      message.error('网络异常');
    } finally {
      setUploading(false);
    }
  };

  const showWarning =
    status?.valid &&
    status.daysRemaining != null &&
    status.daysRemaining <= 30;

  return (
    <Card loading={loading} title={<Text strong>授权许可</Text>}>
      {!isSuperAdmin() && (
        <Alert type="info" showIcon message="仅超级管理员可更换授权文件" style={{ marginBottom: 16 }} />
      )}
      {showWarning && (
        <Alert
          type="warning"
          showIcon
          message={`授权将在 ${status?.daysRemaining} 天后到期，请及时续期`}
          style={{ marginBottom: 16 }}
        />
      )}
      <Descriptions bordered size="small" column={1} style={{ marginBottom: 16 }}>
        <Descriptions.Item label="状态">{status?.valid ? '有效' : '无效'}</Descriptions.Item>
        <Descriptions.Item label="客户">{status?.customer ?? '-'}</Descriptions.Item>
        <Descriptions.Item label="License ID">{status?.licenseId ?? '-'}</Descriptions.Item>
        <Descriptions.Item label="到期时间">{status?.expiresAt ?? '-'}</Descriptions.Item>
        <Descriptions.Item label="剩余天数">{status?.daysRemaining ?? '-'}</Descriptions.Item>
      </Descriptions>
      <Paragraph type="secondary">
        更换授权需上传厂商签发的新 <Text code>.lic</Text> 文件。若授权已过期，请使用系统激活页（无需登录）上传。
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
        disabled={!isSuperAdmin()}
        onClick={openFilePicker}
      >
        上传/更换授权文件
      </Button>
    </Card>
  );
};

export default LicenseSettings;
