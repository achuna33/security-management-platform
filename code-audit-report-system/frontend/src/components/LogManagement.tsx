// @ts-nocheck
import React, { useEffect, useState } from 'react';
import { Alert, Button, Card, DatePicker, Empty, Form, Select, message } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import dayjs from 'dayjs';
import { logApi } from '../services/api';

interface LogResponse {
  totalLines: number;
  page: number;
  size: number;
  totalPages: number;
  lines: string[];
  capped?: boolean;
  capLimit?: number;
}

const LogManagement: React.FC = () => {
  const [form] = Form.useForm();
  const [loading, setLoading] = useState(false);
  const [types, setTypes] = useState<string[]>([]);
  const [data, setData] = useState<LogResponse>({
    totalLines: 0,
    page: 0,
    size: 100,
    totalPages: 0,
    lines: [],
    capped: false,
    capLimit: 5000,
  });

  useEffect(() => {
    loadTypes();
  }, []);

  const loadTypes = async () => {
    try {
      const fetchedTypes = await logApi.getTypes();
      const finalTypes = Array.isArray(fetchedTypes) ? fetchedTypes : ['info', 'error'];
      setTypes(finalTypes);
      form.setFieldsValue({ type: finalTypes[0], date: dayjs(), size: 100 });
      await loadLogs(100, finalTypes[0], dayjs().format('YYYY-MM-DD'));
    } catch (e) {
      message.error('获取日志类型失败');
      setTypes(['info', 'error']);
    }
  };

  const loadLogs = async (size: number | 'all' = 100, type?: string, date?: string) => {
    const values = form.getFieldsValue();
    const finalType = type ?? values.type;
    const finalDate = date ?? (values.date ? values.date.format('YYYY-MM-DD') : undefined);
    const finalSize = size ?? values.size ?? 100;

    if (!finalType) {
      message.warning('请选择日志类型');
      return;
    }

    setLoading(true);
    try {
      const res = await logApi.getLogs({
        type: finalType,
        date: finalDate,
        size: finalSize,
      });
      setData(res);
    } catch (e: any) {
      message.error(e?.message || '读取日志失败');
      setData({ totalLines: 0, page: 0, size: finalSize === 'all' ? 5000 : finalSize, totalPages: 0, lines: [], capped: false, capLimit: 5000 });
    } finally {
      setLoading(false);
    }
  };

  const handleRefresh = () => {
    const values = form.getFieldsValue();
    loadLogs(values.size, values.type, values.date?.format('YYYY-MM-DD'));
  };

  return (
    <Card title="日志管理">
      <Form
        form={form}
        layout="inline"
        style={{ marginBottom: 16 }}
        onValuesChange={() => {
          const values = form.getFieldsValue();
          loadLogs(values.size, values.type, values.date?.format('YYYY-MM-DD'));
        }}
      >
        <Form.Item name="type" label="日志类型" rules={[{ required: true, message: '请选择日志类型' }]}>
          <Select style={{ width: 160 }}>
            {types.map((t) => (
              <Select.Option key={t} value={t}>
                {t === 'error' ? 'error.log' : 'info.log'}
              </Select.Option>
            ))}
          </Select>
        </Form.Item>
        <Form.Item name="date" label="日期">
          <DatePicker allowClear={false} format="YYYY-MM-DD" />
        </Form.Item>
        <Form.Item name="size" label="显示行数">
          <Select style={{ width: 120 }}>
            <Select.Option value={100}>100</Select.Option>
            <Select.Option value={200}>200</Select.Option>
            <Select.Option value={500}>500</Select.Option>
            <Select.Option value={1000}>1000</Select.Option>
            <Select.Option value="all">全部</Select.Option>
          </Select>
        </Form.Item>
        <Form.Item>
          <Button icon={<ReloadOutlined />} onClick={handleRefresh}>
            刷新
          </Button>
        </Form.Item>
      </Form>

      {data.capped ? (
        <Alert
          style={{ marginBottom: 12 }}
          type="warning"
          showIcon
          message={`已按安全上限展示最近 ${data.capLimit || 5000} 行`}
        />
      ) : null}

      <div
        style={{
          minHeight: 460,
          maxHeight: 560,
          overflow: 'auto',
          border: '1px solid #e5e7eb',
          borderRadius: 10,
          background: '#0f172a',
          color: '#e2e8f0',
          padding: 14,
          fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace',
          fontSize: 13,
          lineHeight: 1.65,
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-word',
        }}
      >
        {data.lines.length > 0 ? (
          data.lines.map((line, index) => (
            <div key={index}>
              {index + 1}. {line}
            </div>
          ))
        ) : (
          <div style={{ height: 420, display: 'flex', alignItems: 'center', justifyContent: 'center', background: '#f8fafc', color: '#94a3b8', borderRadius: 8 }}>
            <Empty description="该日期暂无日志或日志文件不存在" />
          </div>
        )}
      </div>

      <div style={{ marginTop: 12, color: '#475569', fontSize: 13 }}>
        共 {data.totalLines} 行，当前展示最近 {data.lines.length} 行
      </div>
    </Card>
  );
};

export default LogManagement;
