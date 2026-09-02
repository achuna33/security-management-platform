import React, { useState, useEffect } from 'react';
import { Button, message, Empty, Tooltip, Popconfirm, Collapse, List, Tag, Badge } from 'antd';
import {
  DownloadOutlined,
  DeleteOutlined,
  FolderOutlined,
  FolderOpenOutlined,
  FileWordOutlined,
  FileImageOutlined,
  FileOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import { fileApi } from '../services/api';

interface File {
  id: number;
  fileName: string;
  filePath: string;
  fileSize: number;
  fileType: string;
  systemName: string | null;
  createdAt: string;
}

/** 根据 systemName 字段决定所属分组（优先使用后端存储的真实系统名） */
const getFileGroup = (file: File): string => {
  // 优先使用后端存储的 systemName（报告导出时会设置）
  if (file.systemName && file.systemName.trim()) {
    return file.systemName.trim();
  }
  // 没有 systemName 时按文件类型分组
  const name = file.fileName.toLowerCase();
  const isImage =
    name.endsWith('.png') ||
    name.endsWith('.jpg') ||
    name.endsWith('.jpeg') ||
    name.endsWith('.gif') ||
    name.endsWith('.webp') ||
    name.endsWith('.svg') ||
    (file.fileType && file.fileType.startsWith('image/'));
  if (isImage) return '图片文件';
  return '其他文件';
};

/** 获取文件图标 */
const getFileIcon = (file: File) => {
  const name = file.fileName.toLowerCase();
  if (name.endsWith('.docx') || name.endsWith('.doc')) {
    return <FileWordOutlined style={{ color: '#2b579a', marginRight: 8 }} />;
  }
  if (
    name.endsWith('.png') ||
    name.endsWith('.jpg') ||
    name.endsWith('.jpeg') ||
    name.endsWith('.gif') ||
    name.endsWith('.webp') ||
    name.endsWith('.svg')
  ) {
    return <FileImageOutlined style={{ color: '#52c41a', marginRight: 8 }} />;
  }
  return <FileOutlined style={{ color: '#8c8c8c', marginRight: 8 }} />;
};

/** 格式化文件大小 */
const formatFileSize = (size: number): string => {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(2)} MB`;
};

/** 格式化日期 */
const formatDate = (dateString: string): string => {
  const date = new Date(dateString);
  return date.toLocaleString('zh-CN');
};

const FileManagement: React.FC = () => {
  const [files, setFiles] = useState<File[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [deleting, setDeleting] = useState<number | null>(null);

  /** 加载用户文件列表 */
  const loadFiles = async () => {
    try {
      setLoading(true);
      const response = await fileApi.getFiles();
      setFiles(response);
    } catch (error) {
      console.error('加载文件失败:', error);
      message.error('加载文件失败');
    } finally {
      setLoading(false);
    }
  };

  /** 下载文件 */
  const handleDownload = async (file: File) => {
    try {
      const response = await fileApi.downloadFile(file.id);
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = file.fileName;
      link.click();
      window.URL.revokeObjectURL(url);
      message.success('文件下载成功');
    } catch (error) {
      console.error('下载文件失败:', error);
      message.error('下载文件失败');
    }
  };

  /** 删除文件 */
  const handleDelete = async (fileId: number) => {
    try {
      setDeleting(fileId);
      await fileApi.deleteFile(fileId);
      message.success('文件删除成功');
      loadFiles();
    } catch (error) {
      console.error('删除文件失败:', error);
      message.error('删除文件失败');
    } finally {
      setDeleting(null);
    }
  };

  useEffect(() => {
    loadFiles();
  }, []);

  // ── 按分组名称聚合文件 ──────────────────────────────────────
  const grouped: Record<string, File[]> = {};
  files.forEach((f) => {
    const group = getFileGroup(f);
    if (!grouped[group]) grouped[group] = [];
    grouped[group].push(f);
  });

  // 分组排序：以系统名称（报告）优先，图片次之，其他最后
  const groupOrder = (key: string) => {
    if (key === '图片文件') return 1;
    if (key === '其他文件' || key === '其他报告') return 2;
    return 0; // 具体系统名称排最前
  };
  const sortedGroups = Object.keys(grouped).sort((a, b) => groupOrder(a) - groupOrder(b));

  const collapseItems = sortedGroups.map((groupName) => {
    const groupFiles = grouped[groupName];
    return {
      key: groupName,
      label: (
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <FolderOutlined style={{ color: '#faad14', fontSize: 17 }} />
          <span style={{ fontWeight: 600, fontSize: 14, color: '#262626' }}>{groupName}</span>
          <Badge count={groupFiles.length} style={{ backgroundColor: '#1677ff' }} />
        </div>
      ),
      children: (
        <List
          dataSource={groupFiles}
          renderItem={(file) => (
            <List.Item
              key={file.id}
              style={{ paddingLeft: 16 }}
              actions={[
                <Tooltip title="下载" key="download">
                  <Button
                    type="primary"
                    size="small"
                    icon={<DownloadOutlined />}
                    onClick={() => handleDownload(file)}
                  >
                    下载
                  </Button>
                </Tooltip>,
                <Popconfirm
                  key="delete"
                  title="确定要删除这个文件吗？"
                  onConfirm={() => handleDelete(file.id)}
                  okText="确定"
                  cancelText="取消"
                >
                  <Button
                    danger
                    size="small"
                    icon={<DeleteOutlined />}
                    loading={deleting === file.id}
                  >
                    删除
                  </Button>
                </Popconfirm>,
              ]}
            >
              <List.Item.Meta
                avatar={getFileIcon(file)}
                title={
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                    <span style={{ fontWeight: 500 }}>{file.fileName}</span>
                    <Tag color="default" style={{ fontSize: 11 }}>
                      {formatFileSize(file.fileSize)}
                    </Tag>
                    {file.fileType && (
                      <Tag color="geekblue" style={{ fontSize: 11 }}>
                        {file.fileType}
                      </Tag>
                    )}
                  </div>
                }
                description={
                  <span style={{ fontSize: 12, color: '#8c8c8c' }}>
                    上传时间：{formatDate(file.createdAt)}
                  </span>
                }
              />
            </List.Item>
          )}
        />
      ),
    };
  });

  return (
    <div
      style={{
        padding: 24,
        backgroundColor: '#ffffff',
        borderRadius: 8,
        boxShadow: '0 2px 8px rgba(0, 0, 0, 0.08)',
      }}
    >
      {/* 标题栏 */}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: 20,
        }}
      >
        <h2 style={{ margin: 0, color: '#2c3e50', fontSize: 18 }}>个人文件夹</h2>
        <Button
          icon={<ReloadOutlined />}
          onClick={loadFiles}
          loading={loading}
        >
          刷新
        </Button>
      </div>

      {/* 文件夹视图 */}
      {files.length === 0 && !loading ? (
        <Empty description="暂无文件" />
      ) : (
        <Collapse
          defaultActiveKey={sortedGroups}
          expandIcon={({ isActive }) =>
            isActive ? (
              <FolderOpenOutlined style={{ color: '#faad14', fontSize: 15 }} />
            ) : (
              <FolderOutlined style={{ color: '#faad14', fontSize: 15 }} />
            )
          }
          items={collapseItems}
          style={{ background: '#fafafa', border: '1px solid #f0f0f0', borderRadius: 8 }}
        />
      )}
    </div>
  );
};

export default FileManagement;
