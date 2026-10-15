import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import { del, get, patch, post, put } from '../../utils/api';

interface ComponentIgnoreRule {
  id: number;
  ecosystem: string;
  componentName: string;
  remark?: string | null;
  enabled: boolean;
  createTime?: string;
  updateTime?: string;
}

interface RuleFormValues {
  ecosystem: string;
  componentName: string;
  remark?: string;
  enabled?: boolean;
}

const ECOSYSTEM_OPTIONS = [
  { value: 'MAVEN', label: 'Maven（填 artifactId，如 spring-core）' },
  { value: 'NPM', label: 'npm（填包名，如 lodash、@scope/util）' },
  { value: 'GO', label: 'Go（填模块路径，如 github.com/gin-gonic/gin）' },
  { value: 'COMPOSER', label: 'PHP/Composer（填 vendor/name，如 symfony/http-foundation）' },
  { value: 'ANY', label: '全生态（名称同时匹配 node_modules/vendor 目录与 jar 文件名）' },
];

const ECOSYSTEM_LABELS: Record<string, string> = {
  MAVEN: 'Maven',
  NPM: 'npm',
  GO: 'Go',
  COMPOSER: 'Composer',
  ANY: '全生态',
};

/** 组件忽略名单：命中组件的代码跳过 SAST 规则扫描与 AI 审计（SCA 组件清单/CVE 不受影响）。 */
const ComponentIgnoreRulesPanel: React.FC = () => {
  const [messageApi, messageHolder] = message.useMessage();
  const [rules, setRules] = useState<ComponentIgnoreRule[]>([]);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<ComponentIgnoreRule | null>(null);
  const [form] = Form.useForm<RuleFormValues>();

  const loadRules = useCallback(async () => {
    setLoading(true);
    try {
      const data = await get<{ content: ComponentIgnoreRule[] }>('/api/component-ignore-rules');
      setRules(data?.content ?? []);
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '加载组件忽略名单失败');
    } finally {
      setLoading(false);
    }
  }, [messageApi]);

  useEffect(() => {
    void loadRules();
  }, [loadRules]);

  const handleToggle = async (record: ComponentIgnoreRule) => {
    try {
      await patch<ComponentIgnoreRule>(`/api/component-ignore-rules/${record.id}/toggle`, {});
      messageApi.success(record.enabled ? '已禁用' : '已启用');
      await loadRules();
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '切换状态失败');
    }
  };

  const handleDelete = async (record: ComponentIgnoreRule) => {
    try {
      await del(`/api/component-ignore-rules/${record.id}`);
      messageApi.success('删除成功');
      await loadRules();
    } catch (err) {
      messageApi.error(err instanceof Error ? err.message : '删除失败');
    }
  };

  const openCreate = () => {
    setEditing(null);
    form.resetFields();
    form.setFieldsValue({ ecosystem: 'MAVEN', enabled: true });
    setModalOpen(true);
  };

  const openEdit = (record: ComponentIgnoreRule) => {
    setEditing(record);
    form.setFieldsValue({
      ecosystem: record.ecosystem,
      componentName: record.componentName,
      remark: record.remark ?? undefined,
      enabled: record.enabled,
    });
    setModalOpen(true);
  };

  const handleSubmit = async () => {
    try {
      const values = await form.validateFields();
      setSaving(true);
      const payload = {
        ecosystem: values.ecosystem,
        componentName: values.componentName.trim(),
        remark: values.remark?.trim() || null,
        enabled: values.enabled ?? true,
      };
      if (editing) {
        await put(`/api/component-ignore-rules/${editing.id}`, payload);
      } else {
        await post('/api/component-ignore-rules', payload);
      }
      messageApi.success(editing ? '更新成功' : '新增成功');
      setModalOpen(false);
      await loadRules();
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      messageApi.error(err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const columns: ColumnsType<ComponentIgnoreRule> = useMemo(() => [
    {
      title: '生态',
      dataIndex: 'ecosystem',
      key: 'ecosystem',
      width: 110,
      render: (value: string) => <Tag>{ECOSYSTEM_LABELS[value] ?? value}</Tag>,
    },
    {
      title: '组件标识',
      dataIndex: 'componentName',
      key: 'componentName',
      render: (value: string) => <Typography.Text code>{value}</Typography.Text>,
    },
    {
      title: '备注',
      dataIndex: 'remark',
      key: 'remark',
      ellipsis: true,
      render: (value?: string | null) => value || '—',
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 80,
      render: (enabled: boolean, record) => (
        <Switch checked={enabled} onChange={() => void handleToggle(record)} />
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 130,
      render: (_, record) => (
        <Space>
          <Button type="link" size="small" onClick={() => openEdit(record)}>
            编辑
          </Button>
          <Popconfirm title="确认删除该忽略规则？" onConfirm={() => void handleDelete(record)}>
            <Button type="link" size="small" danger>
              删除
            </Button>
          </Popconfirm>
        </Space>
      ),
    },
  // eslint-disable-next-line react-hooks/exhaustive-deps
  ], [rules]);

  return (
    <div>
      {messageHolder}
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="名单内组件的代码不进入 SAST 规则扫描、调用图与 AI 审计"
        description="SCA 组件清单与 CVE 比对不受影响，组件版本风险仍由 SCA 报告。名单变更后下一次扫描自动生效（扫描范围指纹变化会触发全量重扫）。"
      />
      <Card
        title="组件忽略名单"
        extra={(
          <Space>
            <Button icon={<ReloadOutlined />} onClick={() => void loadRules()} loading={loading}>
              刷新
            </Button>
            <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
              新增
            </Button>
          </Space>
        )}
      >
        <Table<ComponentIgnoreRule>
          rowKey="id"
          size="middle"
          loading={loading}
          dataSource={rules}
          columns={columns}
          pagination={{ pageSize: 10, showSizeChanger: false }}
          locale={{ emptyText: '暂无忽略规则' }}
        />
      </Card>

      <Modal
        open={modalOpen}
        title={editing ? '编辑忽略规则' : '新增忽略规则'}
        onOk={() => void handleSubmit()}
        onCancel={() => setModalOpen(false)}
        confirmLoading={saving}
        destroyOnClose
      >
        <Form form={form} layout="vertical" style={{ marginTop: 12 }}>
          <Form.Item
            name="ecosystem"
            label="生态"
            rules={[{ required: true, message: '请选择生态' }]}
          >
            <Select options={ECOSYSTEM_OPTIONS} />
          </Form.Item>
          <Form.Item
            name="componentName"
            label="组件标识"
            rules={[
              { required: true, message: '请填写组件标识' },
              {
                pattern: /^[\w.@\/:-]+$/,
                message: '仅支持字母、数字、点、斜杠、@、:、-、_（不允许空格与路径穿越）',
              },
            ]}
            extra="Maven 填 artifactId（可写 group:artifactId）；npm 填包名；Go 填模块路径；PHP 填 vendor/name"
          >
            <Input placeholder="spring-core / lodash / symfony/http-foundation" />
          </Form.Item>
          <Form.Item name="remark" label="备注（可选）">
            <Input.TextArea rows={2} placeholder="忽略原因，如：内网 fork / 误报过多" maxLength={500} />
          </Form.Item>
          <Form.Item name="enabled" label="启用" valuePropName="checked">
            <Switch />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default ComponentIgnoreRulesPanel;
