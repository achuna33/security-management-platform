import React from 'react';
import { Badge, Button, Table, Tooltip, Typography, message } from 'antd';
// Tooltip 仅用于 token 长值展示；列渲染见下方 columns 定义
import { CopyOutlined, StopOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { revokeInstallCommand } from '../services/engineMonitor';
import type { InstallCommandView, InstallStatus } from '../services/engineMonitor';

type Props = {
  records: InstallCommandView[];
  loading: boolean;
  onChanged: () => void;
};

const TERMINAL_STATUSES: InstallStatus[] = ['SUCCEEDED', 'FAILED', 'EXPIRED', 'REVOKED'];

function statusBadge(status?: InstallStatus) {
  switch (status) {
    case 'SUCCEEDED':
      return <Badge status="success" text="已安装" />;
    case 'FAILED':
      return <Badge status="error" text="失败" />;
    case 'EXPIRED':
      return <Badge status="default" text="已过期" />;
    case 'REVOKED':
      return <Badge status="default" text="已撤销" />;
    case 'DOWNLOADING':
      return <Badge status="processing" text="下载中" />;
    case 'INSTALLING':
      return <Badge status="processing" text="安装中" />;
    default:
      return <Badge status="warning" text="待执行" />;
  }
}

/** 安装记录表：每条安装命令一条记录（命令ID/引擎/状态/执行节点/结果/操作）。 */
const EngineInstallRecordsTable: React.FC<Props> = ({ records, loading, onChanged }) => {
  const { Text } = Typography;

  const copyCommand = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      message.success('已复制安装命令');
    } catch {
      message.warning('复制失败，请手动复制');
    }
  };

  const handleRevoke = async (id: number) => {
    try {
      await revokeInstallCommand(id);
      message.success('命令已撤销');
      onChanged();
    } catch (error) {
      message.error(error instanceof Error ? error.message : '撤销失败');
    }
  };

  const columns: ColumnsType<InstallCommandView> = [
    {
      title: '命令 ID',
      dataIndex: 'tokenShort',
      width: 110,
      render: (value: string, row) => (
        <Tooltip title={row.token}>
          <Text className="data-mono" copyable={{ text: row.token, tooltips: ['复制完整 token'] }}>
            {value}…
          </Text>
        </Tooltip>
      ),
    },
    { title: '引擎', dataIndex: 'engineName', width: 140, ellipsis: true },
    { title: '状态', width: 100, render: (_: unknown, row: InstallCommandView) => statusBadge(row.status) },
    {
      title: '执行节点',
      width: 190,
      ellipsis: true,
      render: (_: unknown, row: InstallCommandView) =>
        row.executedHostname
          ? `${row.executedHostname}${row.executedIp ? ` (${row.executedIp})` : ''}`
          : '—',
    },
    {
      title: '包版本',
      dataIndex: 'packageVersion',
      width: 130,
      ellipsis: true,
      render: (value: string | null) => value || '—',
    },
    {
      title: '共享卷',
      width: 90,
      render: (_: unknown, row: InstallCommandView) =>
        row.artifactAccessible == null ? '—' : row.artifactAccessible ? '可达' : '不可达',
    },
    {
      title: '生成人 / 时间',
      width: 170,
      render: (_: unknown, row: InstallCommandView) => (
        <Text type="secondary" style={{ fontSize: 12 }}>
          {row.createdBy || '—'} · {row.createdAt ? new Date(row.createdAt).toLocaleString() : '—'}
        </Text>
      ),
    },
    {
      title: '结果',
      dataIndex: 'resultMessage',
      ellipsis: true,
      render: (value: string | null) => value || '—',
    },
    {
      title: '操作',
      width: 150,
      render: (_: unknown, row: InstallCommandView) => (
        <>
          {row.command && (
            <Button
              size="small"
              type="link"
              icon={<CopyOutlined />}
              onClick={() => copyCommand(row.command || '')}
              disabled={TERMINAL_STATUSES.includes(row.status)}
              title={TERMINAL_STATUSES.includes(row.status) ? '命令已失效（终态）' : '复制安装命令'}
            >
              复制
            </Button>
          )}
          {!TERMINAL_STATUSES.includes(row.status) && (
            <Button size="small" type="link" danger icon={<StopOutlined />} onClick={() => handleRevoke(row.id)}>
              撤销
            </Button>
          )}
        </>
      ),
    },
  ];

  return (
    <Table
      size="small"
      rowKey="id"
      loading={loading}
      pagination={records.length > 10 ? { pageSize: 10, showSizeChanger: false } : false}
      dataSource={records}
      columns={columns}
    />
  );
};

export default EngineInstallRecordsTable;
