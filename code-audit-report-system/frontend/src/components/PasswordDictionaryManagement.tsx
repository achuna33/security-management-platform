import React, { useCallback, useEffect, useState } from 'react';
import {
  Button, Card, Form, Input, Modal, Space, Statistic, Table, Tag, Typography, message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import {
  DatabaseOutlined, DownloadOutlined, PlusOutlined, ReloadOutlined, SearchOutlined,
} from '@ant-design/icons';
import { passwordDictionaryApi } from '../services/api';
import './PasswordDictionaryManagement.css';

interface DictionaryEntry {
  id?: number;
  passwordValue: string;
  source: 'BUILTIN' | 'CUSTOM';
  createdByName?: string;
  createdAt?: string;
}

interface DictionaryStats {
  builtinCount: number;
  customCount: number;
  totalCount: number;
}

const { Title, Text } = Typography;

const formatDate = (value?: string) => {
  if (!value) return '-';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString('zh-CN', { hour12: false });
};

const PasswordDictionaryManagement: React.FC = () => {
  const [entries, setEntries] = useState<DictionaryEntry[]>([]);
  const [stats, setStats] = useState<DictionaryStats>({ builtinCount: 0, customCount: 0, totalCount: 0 });
  const [loading, setLoading] = useState(false);
  const [keyword, setKeyword] = useState('');
  const [page, setPage] = useState(0);
  const [size, setSize] = useState(20);
  const [total, setTotal] = useState(0);
  const [addOpen, setAddOpen] = useState(false);
  const [addLoading, setAddLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [form] = Form.useForm();

  const loadStats = useCallback(async () => {
    const data = await passwordDictionaryApi.stats();
    setStats(data || { builtinCount: 0, customCount: 0, totalCount: 0 });
  }, []);

  const loadEntries = useCallback(async (nextPage = page, nextSize = size, nextKeyword = keyword) => {
    try {
      setLoading(true);
      const data = await passwordDictionaryApi.listEntries({
        keyword: nextKeyword,
        page: nextPage,
        size: nextSize,
      });
      setEntries(data?.content || []);
      setTotal(data?.totalElements || 0);
      setPage(data?.page ?? nextPage);
      setSize(data?.size ?? nextSize);
    } catch (error: any) {
      message.error(error?.message || '加载弱口令字典失败');
    } finally {
      setLoading(false);
    }
  }, [keyword, page, size]);

  useEffect(() => {
    loadEntries(0, size, keyword);
    loadStats().catch(() => undefined);
  }, []);

  const handleSearch = () => {
    loadEntries(0, size, keyword);
  };

  const handleReset = () => {
    setKeyword('');
    loadEntries(0, size, '');
  };

  const handleAdd = async () => {
    try {
      const values = await form.validateFields();
      setAddLoading(true);
      const result = await passwordDictionaryApi.addEntries(values.passwords);
      message.success(`新增 ${result?.addedCount || 0} 条，跳过 ${result?.skippedCount || 0} 条重复词条`);
      setAddOpen(false);
      form.resetFields();
      await Promise.all([loadEntries(0, size, keyword), loadStats()]);
    } catch (error: any) {
      if (error?.errorFields) return;
      message.error(error?.message || '新增弱口令失败');
    } finally {
      setAddLoading(false);
    }
  };

  const handleExport = async () => {
    try {
      setExporting(true);
      await passwordDictionaryApi.exportEntries(keyword);
      message.success('弱口令字典导出成功');
    } catch (error: any) {
      message.error(error?.message || '导出失败，请稍后重试');
    } finally {
      setExporting(false);
    }
  };

  const columns: ColumnsType<DictionaryEntry> = [
    {
      title: '弱口令',
      dataIndex: 'passwordValue',
      key: 'passwordValue',
      render: (value: string) => <Text code className="password-dictionary__value">{value}</Text>,
    },
    {
      title: '来源',
      dataIndex: 'source',
      key: 'source',
      width: 120,
      render: (value: string) => (
        <Tag color={value === 'CUSTOM' ? 'blue' : 'default'}>
          {value === 'CUSTOM' ? '后台新增' : '内置字典'}
        </Tag>
      ),
    },
    {
      title: '添加人',
      dataIndex: 'createdByName',
      key: 'createdByName',
      width: 150,
      render: (value: string, record) => record.source === 'CUSTOM' ? value || '-' : '-',
    },
    {
      title: '添加时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      width: 190,
      render: (value: string, record) => record.source === 'CUSTOM' ? formatDate(value) : '-',
    },
  ];

  return (
    <div className="password-dictionary">
      <div className="password-dictionary__header">
        <div>
          <Title level={3} className="password-dictionary__title">
            <DatabaseOutlined /> 弱口令字典
          </Title>
        </div>
        <Space size={12} wrap className="password-dictionary__stats">
          <Statistic title="内置词条" value={stats.builtinCount} />
          <Statistic title="后台新增" value={stats.customCount} valueStyle={{ color: '#1677ff' }} />
          <Statistic title="当前总量" value={stats.totalCount} />
        </Space>
      </div>

      <Card
        className="password-dictionary__table-card"
        title="当前字典"
        extra={(
          <Space>
            <Button icon={<DownloadOutlined />} loading={exporting} onClick={handleExport}>
              导出
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setAddOpen(true)}>
              批量新增
            </Button>
          </Space>
        )}
      >
        <div className="password-dictionary__toolbar">
          <Input
            allowClear
            value={keyword}
            prefix={<SearchOutlined />}
            placeholder="模糊查询弱口令"
            onChange={(event) => setKeyword(event.target.value)}
            onPressEnter={handleSearch}
          />
          <Button type="primary" icon={<SearchOutlined />} onClick={handleSearch}>查询</Button>
          <Button icon={<ReloadOutlined />} onClick={handleReset}>重置</Button>
        </div>
        <Table<DictionaryEntry>
          rowKey={(record) => record.id ? `custom-${record.id}` : `builtin-${record.passwordValue}`}
          loading={loading}
          columns={columns}
          dataSource={entries}
          pagination={{
            current: page + 1,
            pageSize: size,
            total,
            showSizeChanger: true,
            showTotal: (count) => `共 ${count} 条`,
            onChange: (nextPage, nextSize) => loadEntries(nextPage - 1, nextSize, keyword),
          }}
        />
      </Card>

      <Modal
        title="批量新增弱口令"
        open={addOpen}
        confirmLoading={addLoading}
        onCancel={() => setAddOpen(false)}
        onOk={handleAdd}
        okText="添加"
        destroyOnClose
      >
        <Form form={form} layout="vertical" preserve={false}>
          <Form.Item
            name="passwords"
            label="弱口令"
            rules={[{ required: true, message: '请填写至少一条弱口令' }]}
          >
            <Input.TextArea rows={12} placeholder={'admin123\npassword123\nCompany@123'} />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default PasswordDictionaryManagement;
