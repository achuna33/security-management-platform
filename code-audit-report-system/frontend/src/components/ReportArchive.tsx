import React, { useCallback, useEffect, useState } from 'react';
import { Button, Space, Table, Tag, Typography, message } from 'antd';
import { FileTextOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import dayjs from 'dayjs';
import { reportApi } from '../services/api';

const { Title, Paragraph } = Typography;

interface ReportRecord {
  id: number;
  name: string;
  description?: string;
  projectName?: string;
  version?: string;
  reportType?: string;
  status?: string;
  auditor?: string;
  fileUrl?: string;
  auditDate?: string;
  createdAt?: string;
}

const ReportArchive: React.FC = () => {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(false);
  const [rows, setRows] = useState<ReportRecord[]>([]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await reportApi.getAllReports();
      const list = Array.isArray(data) ? data : [];
      list.sort((a: ReportRecord, b: ReportRecord) => {
        const ta = a.createdAt ? new Date(a.createdAt).getTime() : 0;
        const tb = b.createdAt ? new Date(b.createdAt).getTime() : 0;
        return tb - ta;
      });
      setRows(list);
    } catch (e: any) {
      message.error(e.message || '加载导出归档失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const columns = [
    {
      title: '报告名称',
      dataIndex: 'name',
      key: 'name',
      ellipsis: true,
    },
    {
      title: '系统',
      dataIndex: 'projectName',
      key: 'projectName',
      width: 160,
    },
    {
      title: '版本',
      dataIndex: 'version',
      key: 'version',
      width: 100,
    },
    {
      title: '发现类型',
      dataIndex: 'description',
      key: 'description',
      width: 120,
    },
    {
      title: '类型',
      dataIndex: 'reportType',
      key: 'reportType',
      width: 100,
      render: (v: string) => (
        <Tag color={v === 'retest' ? 'cyan' : 'blue'}>{v === 'retest' ? '复测' : '首轮'}</Tag>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 100,
      render: (v: string) => <Tag>{v || '-'}</Tag>,
    },
    {
      title: '导出人',
      dataIndex: 'auditor',
      key: 'auditor',
      width: 120,
    },
    {
      title: '导出时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      width: 180,
      render: (v: string) => (v ? dayjs(v).format('YYYY-MM-DD HH:mm') : '-'),
    },
    {
      title: '操作',
      key: 'actions',
      width: 200,
      render: (_: unknown, record: ReportRecord) => (
        <Space>
          <Button
            type="link"
            size="small"
            onClick={() => {
              const q = new URLSearchParams();
              if (record.projectName) q.set('systemName', record.projectName);
              if (record.version) q.set('systemVersion', record.version);
              if (record.description) q.set('discoveryType', record.description);
              navigate(`/reports/create?${q.toString()}`);
            }}
          >
            再编辑/导出
          </Button>
          <Button type="link" size="small" onClick={() => navigate('/files')}>
            个人文件
          </Button>
        </Space>
      ),
    },
  ];

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
        <div>
          <Title level={3} style={{ marginBottom: 4 }}>
            <FileTextOutlined style={{ marginRight: 8 }} />
            报告导出归档
          </Title>
          <Paragraph type="secondary" style={{ marginBottom: 0 }}>
            记录每次正式 DOCX 导出的元数据；正文仍由漏洞台账即时生成。文件保存在「个人文件夹」。
          </Paragraph>
        </div>
        <Space>
          <Button icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>
            刷新
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={() => navigate('/reports/create')}>
            新建/导出报告
          </Button>
        </Space>
      </div>
      <Table
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={rows}
        pagination={{ pageSize: 20 }}
      />
    </div>
  );
};

export default ReportArchive;
