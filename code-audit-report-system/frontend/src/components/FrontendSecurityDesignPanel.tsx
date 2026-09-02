import React, { useEffect, useMemo, useState } from 'react';
import dayjs, { Dayjs } from 'dayjs';
import {
  Alert,
  Button,
  Card,
  Col,
  DatePicker,
  Descriptions,
  Form,
  Input,
  Modal,
  Row,
  Select,
  Space,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd';
import type { TableProps } from 'antd';
import {
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import { frontendSecurityDesignApi } from '../services/api';

type ApplicationType = 'WEB' | 'APP' | 'MINI_PROGRAM';
type ImplementationMode = 'SELF_DEVELOPED' | 'PROCURED';

interface FrontendSecurityDesign {
  id: number;
  applicationType: ApplicationType;
  category: string;
  designPoint: string;
  definition: string | null;
  designGoal: string | null;
  designDetails: string | null;
  implementationSteps: string | null;
  implementationMode: ImplementationMode | null;
  guideUpdatedAt: string | null;
  remarks: string | null;
}

interface FrontendSecurityDesignFormValues {
  applicationType: ApplicationType;
  category: string;
  designPoint: string;
  definition: string;
  designGoal: string;
  designDetails: string;
  implementationSteps?: string;
  implementationMode?: ImplementationMode;
  guideUpdatedAt?: Dayjs;
  remarks?: string;
}

const applicationTypes: Array<{ value: ApplicationType; label: string; color: string }> = [
  { value: 'WEB', label: 'Web 应用', color: 'blue' },
  { value: 'APP', label: 'App 应用', color: 'green' },
  { value: 'MINI_PROGRAM', label: '小程序', color: 'gold' },
];

const implementationModes: Array<{ value: ImplementationMode; label: string; color: string }> = [
  { value: 'SELF_DEVELOPED', label: '自研', color: 'cyan' },
  { value: 'PROCURED', label: '采购', color: 'purple' },
];

const pageStyle: React.CSSProperties = {
  minHeight: 560,
};

const headerStyle: React.CSSProperties = {
  display: 'flex',
  alignItems: 'flex-end',
  justifyContent: 'space-between',
  gap: 16,
  flexWrap: 'wrap',
  marginBottom: 18,
};

const metricStyle: React.CSSProperties = {
  minWidth: 96,
  padding: '8px 12px',
  border: '1px solid #e5edf6',
  borderRadius: 8,
  background: '#fff',
  color: '#4b5563',
  textAlign: 'center',
  boxShadow: '0 6px 18px rgba(22, 34, 51, 0.05)',
};

const toolbarCardStyle: React.CSSProperties = {
  marginBottom: 16,
  borderRadius: 10,
  border: '1px solid #e7eef8',
  boxShadow: '0 12px 28px rgba(22, 34, 51, 0.07)',
};

const tableCardStyle: React.CSSProperties = {
  borderRadius: 10,
  border: '1px solid #e7eef8',
  boxShadow: '0 12px 28px rgba(22, 34, 51, 0.06)',
};

const rowActionButtonStyle: React.CSSProperties = {
  width: 34,
  height: 34,
  padding: 0,
  borderRadius: 8,
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  boxShadow: '0 8px 18px rgba(31, 41, 55, 0.08)',
};

const FrontendSecurityDesignPanel: React.FC = () => {
  const [designs, setDesigns] = useState<FrontendSecurityDesign[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [selectedApplicationType, setSelectedApplicationType] = useState<'ALL' | ApplicationType>('ALL');
  const [selectedCategory, setSelectedCategory] = useState<string>();
  const [searchTerm, setSearchTerm] = useState('');
  const [modalOpen, setModalOpen] = useState(false);
  const [editingDesign, setEditingDesign] = useState<FrontendSecurityDesign | null>(null);
  const [form] = Form.useForm<FrontendSecurityDesignFormValues>();

  const fetchDesigns = async () => {
    try {
      setLoading(true);
      const data = await frontendSecurityDesignApi.getAll();
      setDesigns(Array.isArray(data) ? data : []);
      setError('');
    } catch (err) {
      console.error('获取前端安全设计失败:', err);
      setError('获取前端安全设计失败，请稍后重试');
      message.error('获取前端安全设计失败，请稍后重试');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void fetchDesigns();
  }, []);

  const categoryOptions = useMemo(() => {
    const categories = designs
      .filter((item) => selectedApplicationType === 'ALL' || item.applicationType === selectedApplicationType)
      .map((item) => item.category)
      .filter(Boolean);
    return Array.from(new Set(categories)).sort((a, b) => a.localeCompare(b, 'zh-CN'));
  }, [designs, selectedApplicationType]);

  const filteredDesigns = useMemo(() => {
    const keyword = searchTerm.trim().toLowerCase();
    return designs.filter((design) => {
      const matchesType = selectedApplicationType === 'ALL' || design.applicationType === selectedApplicationType;
      const matchesCategory = !selectedCategory || design.category === selectedCategory;
      const searchableText = [
        design.category,
        design.designPoint,
        design.definition,
        design.designGoal,
        design.designDetails,
        design.implementationSteps,
        design.remarks,
      ].filter(Boolean).join(' ').toLowerCase();
      return matchesType && matchesCategory && (!keyword || searchableText.includes(keyword));
    });
  }, [designs, searchTerm, selectedApplicationType, selectedCategory]);

  const categoryCount = new Set(designs.map((item) => item.category).filter(Boolean)).size;
  const typeCount = new Set(designs.map((item) => item.applicationType).filter(Boolean)).size;

  const openAddModal = () => {
    setEditingDesign(null);
    form.resetFields();
    form.setFieldsValue({ applicationType: 'WEB', guideUpdatedAt: dayjs() });
    setModalOpen(true);
  };

  const openEditModal = (design: FrontendSecurityDesign) => {
    setEditingDesign(design);
    form.setFieldsValue({
      applicationType: design.applicationType,
      category: design.category,
      designPoint: design.designPoint,
      definition: design.definition || '',
      designGoal: design.designGoal || '',
      designDetails: design.designDetails || '',
      implementationSteps: design.implementationSteps || '',
      implementationMode: design.implementationMode || undefined,
      guideUpdatedAt: design.guideUpdatedAt ? dayjs(design.guideUpdatedAt) : undefined,
      remarks: design.remarks || '',
    });
    setModalOpen(true);
  };

  const closeModal = () => {
    setModalOpen(false);
    setEditingDesign(null);
    form.resetFields();
  };

  const handleSubmit = async (values: FrontendSecurityDesignFormValues) => {
    const payload = {
      ...values,
      guideUpdatedAt: values.guideUpdatedAt ? values.guideUpdatedAt.format('YYYY-MM-DD') : null,
      implementationSteps: values.implementationSteps || null,
      implementationMode: values.implementationMode || null,
      remarks: values.remarks || null,
    };
    try {
      setSaving(true);
      if (editingDesign) {
        await frontendSecurityDesignApi.update(editingDesign.id, payload);
        message.success('前端安全设计更新成功');
      } else {
        await frontendSecurityDesignApi.create(payload);
        message.success('前端安全设计创建成功');
      }
      closeModal();
      await fetchDesigns();
    } catch (err) {
      console.error('保存前端安全设计失败:', err);
      message.error(err instanceof Error ? err.message : '保存失败，请稍后重试');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = (design: FrontendSecurityDesign) => {
    Modal.confirm({
      title: '确认删除',
      content: `确定删除“${design.designPoint}”吗？删除后不可恢复。`,
      okText: '删除',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          await frontendSecurityDesignApi.remove(design.id);
          message.success('前端安全设计删除成功');
          await fetchDesigns();
        } catch (err) {
          console.error('删除前端安全设计失败:', err);
          message.error(err instanceof Error ? err.message : '删除失败，请稍后重试');
        }
      },
    });
  };

  const applicationTypeLabel = (value: ApplicationType) =>
    applicationTypes.find((item) => item.value === value);
  const implementationModeLabel = (value: ImplementationMode | null) =>
    implementationModes.find((item) => item.value === value);

  const columns: TableProps<FrontendSecurityDesign>['columns'] = [
    {
      title: '应用类型',
      dataIndex: 'applicationType',
      key: 'applicationType',
      width: 110,
      render: (value: ApplicationType) => {
        const option = applicationTypeLabel(value);
        return <Tag color={option?.color}>{option?.label || value}</Tag>;
      },
    },
    {
      title: '检查分类',
      dataIndex: 'category',
      key: 'category',
      width: 110,
      ellipsis: true,
    },
    {
      title: '设计要点',
      dataIndex: 'designPoint',
      key: 'designPoint',
      width: 220,
      ellipsis: true,
    },
    {
      title: '采购/自研',
      dataIndex: 'implementationMode',
      key: 'implementationMode',
      width: 100,
      render: (value: ImplementationMode | null) => {
        const option = implementationModeLabel(value);
        return option ? <Tag color={option.color}>{option.label}</Tag> : '-';
      },
    },
    {
      title: '指南更新时间',
      dataIndex: 'guideUpdatedAt',
      key: 'guideUpdatedAt',
      width: 120,
      render: (value: string | null) => value || '-',
    },
    {
      title: '操作',
      key: 'action',
      width: 104,
      align: 'center',
      render: (_value, record) => (
        <Space size={10}>
          <Tooltip title="编辑">
            <Button
              aria-label="编辑前端安全设计"
              icon={<EditOutlined />}
              onClick={() => openEditModal(record)}
              style={{ ...rowActionButtonStyle, color: '#2563eb', background: '#eff6ff', borderColor: '#bfdbfe' }}
            />
          </Tooltip>
          <Tooltip title="删除">
            <Button
              aria-label="删除前端安全设计"
              icon={<DeleteOutlined />}
              onClick={() => handleDelete(record)}
              style={{ ...rowActionButtonStyle, color: '#dc2626', background: '#fff1f2', borderColor: '#fecdd3' }}
            />
          </Tooltip>
        </Space>
      ),
    },
  ];

  return (
    <div style={pageStyle}>
      <div style={headerStyle}>
        <Typography.Title level={4} style={{ margin: 0 }}>前端安全设计模板</Typography.Title>
        <Space size={12} wrap>
          <div style={metricStyle}>
            <div style={{ fontSize: 20, fontWeight: 600, color: '#1f2937', lineHeight: 1.2 }}>{designs.length}</div>
            <div style={{ fontSize: 12 }}>总数</div>
          </div>
          <div style={metricStyle}>
            <div style={{ fontSize: 20, fontWeight: 600, color: '#1f2937', lineHeight: 1.2 }}>{filteredDesigns.length}</div>
            <div style={{ fontSize: 12 }}>当前显示</div>
          </div>
          <div style={metricStyle}>
            <div style={{ fontSize: 20, fontWeight: 600, color: '#1f2937', lineHeight: 1.2 }}>{typeCount}</div>
            <div style={{ fontSize: 12 }}>应用类型</div>
          </div>
          <div style={metricStyle}>
            <div style={{ fontSize: 20, fontWeight: 600, color: '#1f2937', lineHeight: 1.2 }}>{categoryCount}</div>
            <div style={{ fontSize: 12 }}>检查分类</div>
          </div>
        </Space>
      </div>

      {error && <Alert message={error} type="error" showIcon style={{ marginBottom: 16 }} />}

      <Card style={toolbarCardStyle}>
        <Row gutter={[16, 16]} align="middle" wrap>
          <Col flex="1 1 180px" style={{ minWidth: 180 }}>
            <Select
              aria-label="应用类型"
              value={selectedApplicationType}
              style={{ width: '100%' }}
              onChange={(value) => {
                setSelectedApplicationType(value);
                setSelectedCategory(undefined);
              }}
              options={[
                { value: 'ALL', label: '全部应用类型' },
                ...applicationTypes.map(({ value, label }) => ({ value, label })),
              ]}
            />
          </Col>
          <Col flex="1 1 180px" style={{ minWidth: 180 }}>
            <Select
              aria-label="检查分类"
              allowClear
              placeholder="全部检查分类"
              value={selectedCategory}
              style={{ width: '100%' }}
              onChange={setSelectedCategory}
              options={categoryOptions.map((value) => ({ value, label: value }))}
            />
          </Col>
          <Col flex="1 1 280px" style={{ minWidth: 240 }}>
            <Input
              aria-label="搜索前端安全设计"
              placeholder="搜索设计要点、定义或设计细则"
              prefix={<SearchOutlined />}
              value={searchTerm}
              onChange={(event) => setSearchTerm(event.target.value)}
              allowClear
            />
          </Col>
          <Col flex="0 1 150px" style={{ display: 'flex', justifyContent: 'flex-end' }}>
            <Button type="primary" icon={<PlusOutlined />} onClick={openAddModal} block>
              新增设计
            </Button>
          </Col>
        </Row>
      </Card>

      <Card
        style={tableCardStyle}
        title="前端安全设计列表"
        extra={<span style={{ color: '#6b7280' }}>当前筛选 {filteredDesigns.length} / 共 {designs.length}</span>}
      >
        <Table
          columns={columns}
          dataSource={filteredDesigns}
          rowKey="id"
          loading={loading}
          size="middle"
          pagination={{ pageSize: 10, showSizeChanger: false, showTotal: (total) => `共 ${total} 项` }}
          scroll={{ x: 820 }}
          tableLayout="fixed"
          expandable={{
            expandedRowRender: (record) => (
              <Descriptions size="small" column={1} bordered>
                <Descriptions.Item label="定义">{record.definition || '-'}</Descriptions.Item>
                <Descriptions.Item label="设计目标">{record.designGoal || '-'}</Descriptions.Item>
                <Descriptions.Item label="设计细则">
                  <div style={{ whiteSpace: 'pre-wrap' }}>{record.designDetails || '-'}</div>
                </Descriptions.Item>
                <Descriptions.Item label="执行步骤">
                  <div style={{ whiteSpace: 'pre-wrap' }}>{record.implementationSteps || '-'}</div>
                </Descriptions.Item>
                <Descriptions.Item label="备注">{record.remarks || '-'}</Descriptions.Item>
              </Descriptions>
            ),
          }}
        />
      </Card>

      <Modal
        title={editingDesign ? '编辑前端安全设计' : '新增前端安全设计'}
        open={modalOpen}
        onCancel={closeModal}
        footer={null}
        width={900}
        styles={{ body: { maxHeight: 'calc(100vh - 180px)', overflowY: 'auto', paddingRight: 8 } }}
      >
        <Form form={form} layout="vertical" onFinish={handleSubmit}>
          <Row gutter={[16, 0]}>
            <Col xs={24} md={8}>
              <Form.Item name="applicationType" label="应用类型" rules={[{ required: true, message: '请选择应用类型' }]}>
                <Select options={applicationTypes.map(({ value, label }) => ({ value, label }))} />
              </Form.Item>
            </Col>
            <Col xs={24} md={8}>
              <Form.Item name="category" label="检查分类" rules={[{ required: true, message: '请输入检查分类' }]}>
                <Input maxLength={100} placeholder="如：数据安全" />
              </Form.Item>
            </Col>
            <Col xs={24} md={8}>
              <Form.Item name="implementationMode" label="采购/自研">
                <Select allowClear placeholder="可选" options={implementationModes.map(({ value, label }) => ({ value, label }))} />
              </Form.Item>
            </Col>
          </Row>
          <Row gutter={[16, 0]}>
            <Col xs={24} md={16}>
              <Form.Item name="designPoint" label="设计要点" rules={[{ required: true, message: '请输入设计要点' }]}>
                <Input maxLength={255} placeholder="输入安全设计要点" />
              </Form.Item>
            </Col>
            <Col xs={24} md={8}>
              <Form.Item name="guideUpdatedAt" label="指南更新时间">
                <DatePicker style={{ width: '100%' }} format="YYYY-MM-DD" />
              </Form.Item>
            </Col>
          </Row>
          <Form.Item name="definition" label="定义" rules={[{ required: true, message: '请输入定义' }]}>
            <Input.TextArea rows={3} placeholder="输入安全设计定义" />
          </Form.Item>
          <Form.Item name="designGoal" label="设计目标" rules={[{ required: true, message: '请输入设计目标' }]}>
            <Input.TextArea rows={3} placeholder="输入设计目标" />
          </Form.Item>
          <Form.Item name="designDetails" label="设计细则" rules={[{ required: true, message: '请输入设计细则' }]}>
            <Input.TextArea rows={5} placeholder="输入设计细则，支持换行" />
          </Form.Item>
          <Form.Item name="implementationSteps" label="执行步骤">
            <Input.TextArea rows={4} placeholder="输入执行步骤，支持换行" />
          </Form.Item>
          <Form.Item name="remarks" label="备注">
            <Input.TextArea rows={2} placeholder="输入备注" />
          </Form.Item>
          <div style={{ textAlign: 'right', marginTop: 8 }}>
            <Space>
              <Button onClick={closeModal}>取消</Button>
              <Button type="primary" htmlType="submit" loading={saving}>
                {editingDesign ? '保存修改' : '创建设计'}
              </Button>
            </Space>
          </div>
        </Form>
      </Modal>
    </div>
  );
};

export default FrontendSecurityDesignPanel;
