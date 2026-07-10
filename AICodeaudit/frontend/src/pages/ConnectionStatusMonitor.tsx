import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Badge, Button, Card, Space, Spin, Table, Typography } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { get } from '../utils/api';

interface ConnectionServiceStatus {
  key?: string;
  label?: string;
  endpoint?: string;
  baseUrl?: string;
  status?: 'ok' | 'error';
  message?: string;
  latencyMs?: number;
}

interface ConnectionStatusResponse {
  checkedAt?: string;
  services?: ConnectionServiceStatus[];
}

const ConnectionStatusMonitor: React.FC = () => {
  const [data, setData] = useState<ConnectionStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [errorText, setErrorText] = useState('');

  const loadData = useCallback(async (silent = false) => {
    if (!silent) {
      setLoading(true);
    } else {
      setRefreshing(true);
    }

    try {
      const response = await get<ConnectionStatusResponse>('/api/system-monitor/connection-status');
      setData(response);
      setErrorText('');
    } catch (error) {
      setErrorText(error instanceof Error ? error.message : '加载连接状态失败');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    loadData(false);
    const timer = window.setInterval(() => loadData(true), 10000);
    return () => window.clearInterval(timer);
  }, [loadData]);

  const { Title, Text } = Typography;

  const columns = [
    {
      title: '服务',
      dataIndex: 'label',
      key: 'label',
      width: 120,
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      width: 120,
      render: (status: ConnectionServiceStatus['status']) => (
        status === 'ok'
          ? <Badge status="success" text="正常" />
          : <Badge status="error" text="异常" />
      ),
    },
    {
      title: '连接地址',
      dataIndex: 'endpoint',
      key: 'endpoint',
      render: (_: string, record: ConnectionServiceStatus) => (
        <div>
          <div>{record.endpoint || '-'}</div>
          {record.baseUrl && record.baseUrl !== record.endpoint && (
            <Text type="secondary">探测地址: {record.baseUrl}</Text>
          )}
        </div>
      ),
    },
    {
      title: '耗时 (ms)',
      dataIndex: 'latencyMs',
      key: 'latencyMs',
      width: 120,
      render: (value?: number) => (typeof value === 'number' ? value : '-'),
    },
    {
      title: '详情',
      dataIndex: 'message',
      key: 'message',
    },
  ];

  const errorCount = (data?.services || []).filter((item) => item.status !== 'ok').length;

  return (
    <div style={{ padding: 20 }}>
      <Space style={{ width: '100%', justifyContent: 'space-between', marginBottom: 16 }}>
        <Title level={3} style={{ margin: 0 }}>连接状态监控</Title>
        <Button
          icon={<ReloadOutlined />}
          loading={refreshing}
          onClick={() => loadData(true)}
        >
          立即刷新
        </Button>
      </Space>

      {errorText && (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="连接状态获取异常"
          description={errorText}
        />
      )}

      {!errorText && errorCount > 0 && (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 16 }}
          message={`检测到 ${errorCount} 个服务连接异常`}
          description="请检查对应服务是否已启动，以及环境变量或数据库配置是否正确。"
        />
      )}

      <Card>
        {loading ? (
          <div style={{ minHeight: 180, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Spin size="large" />
          </div>
        ) : (
          <>
            {data?.checkedAt && (
              <Text type="secondary" style={{ display: 'block', marginBottom: 12 }}>
                最近检测时间: {new Date(data.checkedAt).toLocaleString()}
              </Text>
            )}
            <Table
              rowKey="key"
              columns={columns}
              dataSource={data?.services || []}
              pagination={false}
            />
          </>
        )}
      </Card>
    </div>
  );
};

export default ConnectionStatusMonitor;
