import React, { useState } from 'react';
import { Button, Modal, Typography, Upload, message } from 'antd';
import { DownloadOutlined, UploadOutlined } from '@ant-design/icons';
import { userApi } from '../services/api';

const { Paragraph } = Typography;

interface UserImportModalProps {
  open: boolean;
  onClose: () => void;
  onSuccess: () => void;
}

const UserImportModal: React.FC<UserImportModalProps> = ({ open, onClose, onSuccess }) => {
  const [loading, setLoading] = useState(false);

  const handleDownloadTemplate = async () => {
    try {
      await userApi.downloadImportTemplate();
      message.success('模板已下载');
    } catch (error: any) {
      message.error(error.message || '下载失败');
    }
  };

  const handleImport = async (file: File) => {
    setLoading(true);
    try {
      const result = await userApi.importXlsx(file);
      message.success(
        `导入完成：成功 ${result.successCount}，跳过 ${result.skippedCount}，失败 ${result.failedCount}`,
      );
      if (result.messages?.length) {
        Modal.info({
          title: '导入详情',
          width: 560,
          content: (
            <div style={{ maxHeight: 300, overflow: 'auto' }}>
              {result.messages.map((msg: string, i: number) => (
                <div key={i} style={{ marginBottom: 4, fontSize: 13 }}>{msg}</div>
              ))}
            </div>
          ),
        });
      }
      onSuccess();
      onClose();
    } catch (error: any) {
      message.error(error.message || '导入失败');
    } finally {
      setLoading(false);
    }
    return false;
  };

  return (
    <Modal
      title="批量导入用户"
      open={open}
      onCancel={onClose}
      footer={null}
      width={560}
      destroyOnClose
    >
      <Paragraph type="secondary">
        请先下载 Excel 模板，按列填写用户信息后上传。模板字段：用户名、工号（可选）、邮箱（可选）、密码、角色、业务线（可选，多条用逗号/分号分隔，须与「业务线管理」中已启用名称一致）。
        兼容旧模板列名「业务线」。角色可选 super_admin、code_auditor、penetration_tester、developer 或对应中文名称。单次最多 500 条。
      </Paragraph>
      <Button
        icon={<DownloadOutlined />}
        onClick={handleDownloadTemplate}
        style={{ marginBottom: 16, marginRight: 12 }}
      >
        下载导入模板
      </Button>
      <Upload
        accept=".xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        showUploadList={false}
        beforeUpload={handleImport}
        disabled={loading}
      >
        <Button icon={<UploadOutlined />} loading={loading} type="primary">
          选择 XLSX 文件并导入
        </Button>
      </Upload>
    </Modal>
  );
};

export default UserImportModal;
