import React, { useState, useEffect, useCallback } from 'react';
import {
  Table,
  Button,
  Input,
  Space,
  Modal,
  Form,
  Switch,
  Tag,
  Tooltip,
  Popconfirm,
  Typography,
  Card,
  Row,
  Col,
  message,
  Select,
  Radio,
  Alert,
} from 'antd';
import {
  PlusOutlined,
  EditOutlined,
  DeleteOutlined,
  SearchOutlined,
  ReloadOutlined,
  EyeOutlined,
  EyeInvisibleOutlined,
  EnvironmentOutlined,
  FormatPainterOutlined,
  MinusCircleOutlined,
} from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Title, Text } = Typography;
const { TextArea } = Input;
const { Option } = Select;

// ── 类型定义 ──────────────────────────────────────────────────────────────
type VarType = 'STRING' | 'JSON' | 'LIST';

interface EnvVariable {
  id: number;
  varName: string;
  varDescription: string;
  varValue: string;
  varType: VarType;
  enabled: boolean;
  createTime: string;
  updateTime: string;
}

interface PageResult {
  content: EnvVariable[];
  totalElements: number;
  totalPages: number;
  currentPage: number;
  size: number;
}

// ── 类型配置 ──────────────────────────────────────────────────────────────
const VAR_TYPE_CONFIG: Record<VarType, { color: string; label: string; desc: string }> = {
  STRING: { color: 'blue',   label: 'STRING', desc: '普通字符串' },
  JSON:   { color: 'orange', label: 'JSON',   desc: 'JSON 对象或数组' },
  LIST:   { color: 'green',  label: 'LIST',   desc: '列表（多个字符串条目）' },
};

// ── API 工具 ──────────────────────────────────────────────────────────────
const API_BASE = '/api/env-variables';

function authHeaders(): HeadersInit {
  const token = localStorage.getItem('token');
  return {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };
}

async function fetchList(keyword: string, page: number, size: number): Promise<PageResult> {
  const params = new URLSearchParams({
    page: String(page), size: String(size),
    sortBy: 'createTime', sortDir: 'desc',
    ...(keyword ? { keyword } : {}),
  });
  const resp = await fetch(`${API_BASE}?${params}`, { headers: authHeaders() });
  if (!resp.ok) throw new Error(await resp.text());
  return resp.json();
}

async function createVar(data: Partial<EnvVariable>): Promise<EnvVariable> {
  const resp = await fetch(API_BASE, { method: 'POST', headers: authHeaders(), body: JSON.stringify(data) });
  if (!resp.ok) { const e = await resp.json(); throw new Error(e.error || '创建失败'); }
  return resp.json();
}

async function updateVar(id: number, data: Partial<EnvVariable>): Promise<EnvVariable> {
  const resp = await fetch(`${API_BASE}/${id}`, { method: 'PUT', headers: authHeaders(), body: JSON.stringify(data) });
  if (!resp.ok) { const e = await resp.json(); throw new Error(e.error || '更新失败'); }
  return resp.json();
}

async function deleteVar(id: number): Promise<void> {
  const resp = await fetch(`${API_BASE}/${id}`, { method: 'DELETE', headers: authHeaders() });
  if (!resp.ok) { const e = await resp.json(); throw new Error(e.error || '删除失败'); }
}

async function toggleVar(id: number): Promise<EnvVariable> {
  const resp = await fetch(`${API_BASE}/${id}/toggle`, { method: 'PATCH', headers: authHeaders() });
  if (!resp.ok) { const e = await resp.json(); throw new Error(e.error || '切换失败'); }
  return resp.json();
}

// ── JSON 工具 ─────────────────────────────────────────────────────────────
function isValidJson(str: string): boolean {
  try { JSON.parse(str); return true; } catch { return false; }
}
function formatJson(str: string): string {
  try { return JSON.stringify(JSON.parse(str), null, 2); } catch { return str; }
}

// ── LIST 存储格式：JSON 数组字符串 ─────────────────────────────────────────
function listToValue(items: string[]): string {
  return JSON.stringify(items);
}
function valueToList(str: string): string[] {
  try {
    const parsed = JSON.parse(str);
    if (Array.isArray(parsed)) return parsed.map(String);
  } catch {}
  // 兼容逗号分隔
  return str ? str.split(',').map(s => s.trim()).filter(Boolean) : [];
}

// ── 值预览组件 ────────────────────────────────────────────────────────────
const ValuePreview: React.FC<{ value: string; varType: VarType; visible: boolean }> = ({ value, varType, visible }) => {
  if (!visible) return <Text code>••••••••••••</Text>;

  if (varType === 'LIST') {
    const items = valueToList(value);
    return (
      <Space size={4} wrap>
        {items.slice(0, 4).map((item, i) => (
          <Tag key={i} color="geekblue" style={{ fontSize: 12 }}>{item}</Tag>
        ))}
        {items.length > 4 && <Tag>+{items.length - 4}</Tag>}
        {items.length === 0 && <Text type="secondary">（空列表）</Text>}
      </Space>
    );
  }

  if (varType === 'JSON') {
    return (
      <Text
        code
        style={{ fontSize: 12, maxWidth: 200, display: 'inline-block',
          overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', verticalAlign: 'middle' }}
        title={value}
      >
        {value}
      </Text>
    );
  }

  return (
    <Text
      code
      style={{ maxWidth: 200, display: 'inline-block',
        overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', verticalAlign: 'middle' }}
      title={value}
    >
      {value}
    </Text>
  );
};

// ── LIST 动态编辑器 ────────────────────────────────────────────────────────
const ListEditor: React.FC<{ value?: string; onChange?: (v: string) => void }> = ({ value, onChange }) => {
  const [items, setItems] = useState<string[]>(() => valueToList(value || '[]'));
  const [inputVal, setInputVal] = useState('');

  // 同步外部 value 变化（切换类型时重置）
  useEffect(() => {
    setItems(valueToList(value || '[]'));
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const emit = (list: string[]) => {
    setItems(list);
    onChange?.(listToValue(list));
  };

  const addItem = () => {
    const v = inputVal.trim();
    if (!v) return;
    if (items.includes(v)) { message.warning('条目已存在'); return; }
    emit([...items, v]);
    setInputVal('');
  };

  const removeItem = (idx: number) => emit(items.filter((_, i) => i !== idx));

  return (
    <div>
      <Space wrap style={{ marginBottom: 8 }}>
        {items.map((item, i) => (
          <Tag
            key={i}
            color="geekblue"
            closable
            onClose={() => removeItem(i)}
            style={{ fontSize: 13, padding: '2px 8px' }}
          >
            {item}
          </Tag>
        ))}
        {items.length === 0 && <Text type="secondary">暂无条目，请在下方添加</Text>}
      </Space>
      <Space.Compact style={{ width: '100%' }}>
        <Input
          placeholder="输入条目值，按回车或点击添加"
          value={inputVal}
          onChange={e => setInputVal(e.target.value)}
          onPressEnter={addItem}
          style={{ flex: 1 }}
        />
        <Button type="primary" icon={<PlusOutlined />} onClick={addItem}>添加</Button>
      </Space.Compact>
      <Text type="secondary" style={{ fontSize: 12 }}>
        已有 {items.length} 个条目，存储为 JSON 数组格式
      </Text>
    </div>
  );
};

// ── JSON 编辑器 ────────────────────────────────────────────────────────────
const JsonEditor: React.FC<{ value?: string; onChange?: (v: string) => void }> = ({ value, onChange }) => {
  const tokens = useThemeTokens();
  const [jsonError, setJsonError] = useState('');

  const handleChange = (v: string) => {
    setJsonError(isValidJson(v) ? '' : '不是合法的 JSON 格式');
    onChange?.(v);
  };

  const handleFormat = () => {
    if (!value) return;
    if (!isValidJson(value)) { message.error('JSON 格式不合法，无法格式化'); return; }
    const formatted = formatJson(value);
    onChange?.(formatted);
    setJsonError('');
    message.success('格式化成功');
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 4 }}>
        <Button size="small" icon={<FormatPainterOutlined />} onClick={handleFormat}>
          格式化
        </Button>
      </div>
      <TextArea
        value={value}
        onChange={e => handleChange(e.target.value)}
        placeholder={'输入合法的 JSON，例如：\n{"key": "value"}\n或\n["item1", "item2"]'}
        autoSize={{ minRows: 4, maxRows: 12 }}
        style={{
          fontFamily: 'monospace',
          fontSize: 13,
          borderColor: jsonError ? tokens.color.status.error : undefined,
        }}
      />
      {jsonError && (
        <Text type="danger" style={{ fontSize: 12 }}>{jsonError}</Text>
      )}
    </div>
  );
};

// ── 主页面组件 ─────────────────────────────────────────────────────────────
const EnvVariables: React.FC = () => {
  const tokens = useThemeTokens();
  const [data, setData] = useState<EnvVariable[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [keyword, setKeyword] = useState('');
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(10);

  const [modalVisible, setModalVisible] = useState(false);
  const [editingRecord, setEditingRecord] = useState<EnvVariable | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [formVarType, setFormVarType] = useState<VarType>('STRING');

  const [visibleValues, setVisibleValues] = useState<Set<number>>(new Set());

  const [form] = Form.useForm();

  // ── 数据加载 ──────────────────────────────────────────────────────────
  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const result = await fetchList(keyword, page, pageSize);
      setData(result.content);
      setTotal(result.totalElements);
    } catch (e: any) {
      message.error(e.message || '加载失败');
    } finally {
      setLoading(false);
    }
  }, [keyword, page, pageSize]);

  useEffect(() => { loadData(); }, [loadData]);

  // ── 新增 / 编辑弹窗 ─────────────────────────────────────────────────
  const openCreate = () => {
    setEditingRecord(null);
    setFormVarType('STRING');
    form.resetFields();
    form.setFieldsValue({ enabled: true, varType: 'STRING', varValue: '' });
    setModalVisible(true);
  };

  const openEdit = (record: EnvVariable) => {
    setEditingRecord(record);
    const vt = (record.varType as VarType) || 'STRING';
    setFormVarType(vt);
    form.setFieldsValue({
      varName: record.varName,
      varDescription: record.varDescription,
      varValue: record.varValue,
      varType: vt,
      enabled: record.enabled,
    });
    setModalVisible(true);
  };

  const handleSubmit = async () => {
    try {
      const values = await form.validateFields();
      // 以 formVarType state 作为权威值（兜底 Form.Item 时序问题）
      const payload = { ...values, varType: formVarType };
      // JSON 类型额外校验
      if (payload.varType === 'JSON' && !isValidJson(payload.varValue || '')) {
        message.error('JSON 格式不合法，请检查后提交');
        return;
      }
      setSubmitting(true);
      if (editingRecord) {
        await updateVar(editingRecord.id, payload);
        message.success('更新成功');
      } else {
        await createVar(payload);
        message.success('创建成功');
      }
      setModalVisible(false);
      loadData();
    } catch (e: any) {
      if (e?.errorFields) return;
      message.error(e.message || '操作失败');
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (id: number) => {
    try { await deleteVar(id); message.success('删除成功'); loadData(); }
    catch (e: any) { message.error(e.message || '删除失败'); }
  };

  const handleToggle = async (id: number) => {
    try { await toggleVar(id); loadData(); }
    catch (e: any) { message.error(e.message || '切换失败'); }
  };

  const toggleValueVisible = (id: number) => {
    setVisibleValues(prev => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  };

  // ── 类型变更时重置值 ─────────────────────────────────────────────────
  const handleTypeChange = (vt: VarType) => {
    setFormVarType(vt);
    // 显式同步到 Form 字段（避免 destroyOnClose 时时序问题）
    form.setFieldValue('varType', vt);
    // 切换类型时清空值，避免格式冲突
    const defaultVal = vt === 'LIST' ? '[]' : vt === 'JSON' ? '{}' : '';
    form.setFieldValue('varValue', defaultVal);
  };

  // ── 值列渲染 ──────────────────────────────────────────────────────────
  const columns: ColumnsType<EnvVariable> = [
    { title: 'ID', dataIndex: 'id', width: 65 },
    {
      title: '变量名',
      dataIndex: 'varName',
      width: 200,
      render: (val: string) => <Text code copyable style={{ fontSize: 13 }}>{val}</Text>,
    },
    {
      title: '类型',
      dataIndex: 'varType',
      width: 90,
      render: (vt: VarType) => {
        const cfg = VAR_TYPE_CONFIG[vt] || VAR_TYPE_CONFIG.STRING;
        return <Tag color={cfg.color}>{cfg.label}</Tag>;
      },
    },
    {
      title: '变量描述',
      dataIndex: 'varDescription',
      ellipsis: true,
      render: (val: string) => val || <Text type="secondary">—</Text>,
    },
    {
      title: '变量值',
      dataIndex: 'varValue',
      width: 300,
      render: (val: string, record: EnvVariable) => {
        const visible = visibleValues.has(record.id);
        return (
          <Space align="center">
            <ValuePreview value={val} varType={(record.varType as VarType) || 'STRING'} visible={visible} />
            <Tooltip title={visible ? '隐藏' : '显示'}>
              <Button
                type="text" size="small"
                icon={visible ? <EyeInvisibleOutlined /> : <EyeOutlined />}
                onClick={() => toggleValueVisible(record.id)}
              />
            </Tooltip>
          </Space>
        );
      },
    },
    {
      title: '状态',
      dataIndex: 'enabled',
      width: 80,
      render: (en: boolean) => en ? <Tag color="success">启用</Tag> : <Tag color="default">禁用</Tag>,
    },
    {
      title: '创建时间',
      dataIndex: 'createTime',
      width: 160,
      render: (val: string) => val ? new Date(val).toLocaleString('zh-CN') : '—',
    },
    {
      title: '操作',
      key: 'action',
      width: 180,
      fixed: 'right',
      render: (_: any, record: EnvVariable) => (
        <Space size="small">
          <Button type="link" size="small" icon={<EditOutlined />} onClick={() => openEdit(record)}>编辑</Button>
          <Tooltip title={record.enabled ? '点击禁用' : '点击启用'}>
            <Switch size="small" checked={record.enabled} onChange={() => handleToggle(record.id)} />
          </Tooltip>
          <Popconfirm
            title="确认删除该环境变量？"
            description="删除后不可恢复。"
            onConfirm={() => handleDelete(record.id)}
            okText="删除" cancelText="取消"
            okButtonProps={{ danger: true }}
          >
            <Button type="link" size="small" danger icon={<DeleteOutlined />}>删除</Button>
          </Popconfirm>
        </Space>
      ),
    },
  ];

  // ── 弹窗内值编辑区（根据类型切换） ───────────────────────────────────
  const renderValueEditor = () => {
    if (formVarType === 'JSON') {
      return (
        <Form.Item
          label="变量值（JSON）"
          name="varValue"
          rules={[
            { required: true, message: '请输入 JSON 值' },
            { validator: (_, v) => isValidJson(v || '') ? Promise.resolve() : Promise.reject('不是合法的 JSON 格式') },
          ]}
        >
          <JsonEditor />
        </Form.Item>
      );
    }

    if (formVarType === 'LIST') {
      return (
        <Form.Item
          label="变量值（LIST）"
          name="varValue"
          rules={[{ required: true, message: '请至少添加一个条目' }]}
        >
          <ListEditor />
        </Form.Item>
      );
    }

    // STRING：不设字数上限（后端 var_value 为 MEDIUMTEXT）
    return (
      <Form.Item
        label="变量值"
        name="varValue"
        rules={[{ required: true, message: '请输入变量值' }]}
      >
        <TextArea
          placeholder="输入变量值"
          autoSize={{ minRows: 6, maxRows: 28 }}
        />
      </Form.Item>
    );
  };

  // ── Render ────────────────────────────────────────────────────────────
  return (
    <div>
      {/* 页头 */}
      <Row justify="space-between" align="middle" style={{ marginBottom: 16 }}>
        <Col>
          <Space>
            <EnvironmentOutlined style={{ fontSize: 22, color: tokens.color.primary }} />
            <Title level={4} style={{ margin: 0 }}>环境变量管理</Title>
          </Space>
          <div>
            <Text type="secondary" style={{ fontSize: 13 }}>
              管理系统运行的环境变量，支持 STRING、JSON、LIST 三种值类型。
            </Text>
          </div>
        </Col>
        <Col>
          <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>新增变量</Button>
        </Col>
      </Row>

      {/* 类型说明 */}
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message={
          <Space size="large">
            <span><Tag color="blue">STRING</Tag>普通字符串值</span>
            <span><Tag color="orange">JSON</Tag>JSON 对象或数组，带语法校验与格式化</span>
            <span><Tag color="green">LIST</Tag>字符串列表，以 JSON 数组存储</span>
          </Space>
        }
      />

      {/* 搜索栏 */}
      <Card size="small" style={{ marginBottom: 16 }}>
        <Row gutter={12}>
          <Col flex="auto">
            <Input
              placeholder="搜索变量名或描述..."
              prefix={<SearchOutlined />}
              value={keyword}
              onChange={e => setKeyword(e.target.value)}
              onPressEnter={() => { setPage(0); loadData(); }}
              allowClear
            />
          </Col>
          <Col>
            <Space>
              <Button type="primary" icon={<SearchOutlined />} onClick={() => { setPage(0); loadData(); }}>搜索</Button>
              <Button icon={<ReloadOutlined />} onClick={() => { setKeyword(''); setPage(0); setTimeout(loadData, 0); }}>重置</Button>
            </Space>
          </Col>
        </Row>
      </Card>

      {/* 表格 */}
      <Table
        columns={columns}
        dataSource={data}
        rowKey="id"
        loading={loading}
        scroll={{ x: 1000 }}
        pagination={{
          current: page + 1, pageSize, total,
          showSizeChanger: true,
          showTotal: (t) => `共 ${t} 条`,
          onChange: (p, ps) => { setPage(p - 1); setPageSize(ps); },
        }}
      />

      {/* 新增/编辑弹窗 */}
      <Modal
        title={
          <Space>
            <EnvironmentOutlined />
            {editingRecord ? '编辑环境变量' : '新增环境变量'}
          </Space>
        }
        open={modalVisible}
        onOk={handleSubmit}
        onCancel={() => setModalVisible(false)}
        confirmLoading={submitting}
        okText={editingRecord ? '保存' : '创建'}
        cancelText="取消"
        width={600}
        destroyOnClose
      >
        <Form form={form} layout="vertical" requiredMark="optional" style={{ marginTop: 8 }}>
          <Form.Item
            label="变量名"
            name="varName"
            rules={[
              { required: true, message: '请输入变量名' },
              { max: 100, message: '不超过100字符' },
              { pattern: /^[A-Za-z0-9_.\-]+$/, message: '只能包含字母、数字、下划线、点和连字符' },
            ]}
          >
            <Input placeholder="如 DATABASE_URL 或 app.secret.key" prefix={<EnvironmentOutlined />} />
          </Form.Item>

          <Form.Item label="变量描述" name="varDescription" rules={[{ max: 500, message: '不超过500字符' }]}>
            <TextArea placeholder="描述该变量的用途（可选）" autoSize={{ minRows: 2, maxRows: 4 }} />
          </Form.Item>

          {/* 值类型选择 */}
          <Form.Item label="值类型" name="varType" initialValue="STRING">
            <Radio.Group
              onChange={e => handleTypeChange(e.target.value as VarType)}
              optionType="button"
              buttonStyle="solid"
            >
              <Radio.Button value="STRING">
                <Tag color="blue" style={{ border: 'none', background: 'transparent', margin: 0, padding: 0 }}>STRING</Tag>
                &nbsp;字符串
              </Radio.Button>
              <Radio.Button value="JSON">
                <Tag color="orange" style={{ border: 'none', background: 'transparent', margin: 0, padding: 0 }}>JSON</Tag>
                &nbsp;JSON
              </Radio.Button>
              <Radio.Button value="LIST">
                <Tag color="green" style={{ border: 'none', background: 'transparent', margin: 0, padding: 0 }}>LIST</Tag>
                &nbsp;列表
              </Radio.Button>
            </Radio.Group>
          </Form.Item>

          {/* 根据类型渲染不同编辑器 */}
          {renderValueEditor()}

          <Form.Item label="启用状态" name="enabled" valuePropName="checked">
            <Switch checkedChildren="启用" unCheckedChildren="禁用" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  );
};

export default EnvVariables;
