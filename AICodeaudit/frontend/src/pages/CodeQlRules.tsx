import React, { useState, useEffect } from 'react';
import {
  Card,
  Table,
  Button,
  Modal,
  Form,
  Input,
  Select,
  Switch,
  message,
  Typography,
  Space,
  Popconfirm,
  Tag,
  Divider,
  Tooltip
} from 'antd';
import {
  PlusOutlined,
  EditOutlined,
  DeleteOutlined,
  ReloadOutlined
} from '@ant-design/icons';
import { get, post, put, del } from '../utils/api';

const { Title, Text, Paragraph } = Typography;
const { Option } = Select;
const { TextArea } = Input;

// 严重程度选项
const SEVERITY_LEVELS = [
  { value: 'CRITICAL', label: '严重', color: 'red' },
  { value: 'HIGH', label: '高危', color: 'orange' },
  { value: 'MEDIUM', label: '中危', color: 'yellow' },
  { value: 'LOW', label: '低危', color: 'blue' }
];

// CodeQL规则页面组件
const CodeQlRules: React.FC = () => {
  const [rules, setRules] = useState<any[]>([]);
  const [vulnerabilityTypes, setVulnerabilityTypes] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [modalVisible, setModalVisible] = useState(false);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [currentRule, setCurrentRule] = useState<any>(null);
  const [form] = Form.useForm();
  const [messageApi, messageHolder] = message.useMessage();
  const [codeqlPreviewVisible, setCodeqlPreviewVisible] = useState(false);
  const [codeqlPreviewText, setCodeqlPreviewText] = useState('');

  // 获取CodeQL规则列表
  const fetchRules = async () => {
    try {
      setLoading(true);
      const data = await get('/api/codeql-rules');
      setRules(Array.isArray(data) ? data : []);
    } catch (error) {
      messageApi.error('获取CodeQL规则列表失败');
    } finally {
      setLoading(false);
    }
  };

  // 初始化默认CodeQL规则
  const initializeDefaultRules = async () => {
    try {
      setLoading(true);
      const data = await post('/api/codeql-rules/initialize', {});
      if (data.success) {
        messageApi.success('默认CodeQL规则初始化成功');
        fetchRules();
      } else {
        messageApi.error('默认CodeQL规则初始化失败');
      }
    } catch (error) {
      messageApi.error('默认CodeQL规则初始化失败');
    } finally {
      setLoading(false);
    }
  };

  // 打开添加规则模态框
  const showAddModal = () => {
    form.resetFields();
    setCurrentRule(null);
    setModalVisible(true);
  };

  // 打开编辑规则模态框
  const showEditModal = (rule: any) => {
    setCurrentRule(rule);
    form.setFieldsValue(rule);
    setModalVisible(true);
  };

  // 保存规则
  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      const payload = { ...values } as Record<string, any>;
      setConfirmLoading(true);
      
      let data;
      if (currentRule) {
        // 更新规则
        data = await put(`/api/codeql-rules/${currentRule.id}`, payload);
      } else {
        // 新增规则
        data = await post('/api/codeql-rules', payload);
      }
      messageApi.success(currentRule ? '规则更新成功' : '规则创建成功');
      setModalVisible(false);
      fetchRules();
    } catch (error) {
      messageApi.error('保存失败，请检查表单数据');
    } finally {
      setConfirmLoading(false);
    }
  };

  // 删除规则
  const handleDelete = async (id: number) => {
    try {
      setLoading(true);
      await del(`/api/codeql-rules/${id}`);
      messageApi.success('规则删除成功');
      fetchRules();
    } catch (error) {
      messageApi.error('规则删除失败');
    } finally {
      setLoading(false);
    }
  };

  // 切换规则状态
  const handleToggleStatus = async (id: number, enabled: boolean) => {
    try {
      setLoading(true);
      await put(`/api/codeql-rules/${id}/status`, { enabled });
      messageApi.success(enabled ? '规则已启用' : '规则已禁用');
      fetchRules();
    } catch (error) {
      messageApi.error('状态更新失败');
    } finally {
      setLoading(false);
    }
  };

  // 获取漏洞类型列表
  const fetchVulnerabilityTypes = async () => {
    try {
      setLoading(true);
      const data = await get('/api/sast-rules/types');
      if (data.success) {
        setVulnerabilityTypes(data.data || []);
      } else {
        messageApi.error('获取漏洞类型失败');
      }
    } catch (error) {
      messageApi.error('获取漏洞类型失败');
    } finally {
      setLoading(false);
    }
  };

  // 获取严重程度标签
  const getSeverityTag = (severity: string) => {
    const level = SEVERITY_LEVELS.find(l => l.value === severity);
    if (level) {
      return <Tag color={level.color}>{level.label}</Tag>;
    }
    return <Tag>{severity}</Tag>;
  };

  // 获取规则类型标签
  const getRuleTypeTag = (ruleType: string) => {
    const type = vulnerabilityTypes.find(t => t.typeName === ruleType);
    if (type) {
      return <Tag color="blue">{type.typeName}</Tag>;
    }
    return <Tag>{ruleType}</Tag>;
  };

  // 表格列配置
  const columns = [
    {
      title: '规则名称',
      dataIndex: 'ruleName',
      key: 'ruleName',
      width: 220,
      render: (text: string) => <Text strong>{text}</Text>
    },
    {
      title: '规则类型',
      dataIndex: 'ruleType',
      key: 'ruleType',
      width: 120,
      render: (text: string) => getRuleTypeTag(text)
    },
    {
      title: '严重程度',
      dataIndex: 'severity',
      key: 'severity',
      width: 120,
      render: (text: string) => getSeverityTag(text)
    },
    {
      title: '启用',
      dataIndex: 'enabled',
      key: 'enabled',
      width: 90,
      render: (enabled: boolean, record: any) => (
        <Switch
          checked={enabled}
          onChange={(checked) => handleToggleStatus(record.id, checked)}
        />
      )
    },
    {
      title: 'CodeQL 语句',
      dataIndex: 'codeqlQuery',
      key: 'codeqlQuery',
      render: (text: string) => (
        <Space>
          <Tooltip title={text}>
            <Text code ellipsis style={{ maxWidth: 420, display: 'inline-block' }}>
              {text || '未配置'}
            </Text>
          </Tooltip>
          <Button size="small" onClick={() => showCodeqlPreview(text || '')}>
            查看全文
          </Button>
        </Space>
      )
    },
    {
      title: '操作',
      key: 'action',
      width: 150,
      render: (_: any, record: any) => (
        <Space size="middle">
          <Button
            type="primary"
            icon={<EditOutlined />}
            size="small"
            onClick={() => showEditModal(record)}
          >
            编辑
          </Button>
          <Popconfirm
            title="确认删除"
            description="确定要删除此CodeQL规则吗？"
            onConfirm={() => handleDelete(record.id)}
            okText="确认"
            cancelText="取消"
          >
            <Button
              danger
              icon={<DeleteOutlined />}
              size="small"
            />
          </Popconfirm>
        </Space>
      )
    },
  ];

  const showCodeqlPreview = (query: string) => {
    setCodeqlPreviewText(query || '');
    setCodeqlPreviewVisible(true);
  };

  // 初始化
  useEffect(() => {
    fetchRules();
    fetchVulnerabilityTypes();
  }, []);

  return (
    <div style={{ padding: '20px' }}>
      {messageHolder}
      <Title level={2} style={{ fontWeight: 700, marginBottom: '32px' }}>
        CodeQL规则配置
      </Title>
      
      {/* CodeQL规则管理卡片 */}
      <Card
        hoverable
        style={{ borderRadius: '8px', marginBottom: '24px' }}
        title={<Text strong>CodeQL规则管理</Text>}
        extra={
          <Space>
            <Button
              icon={<ReloadOutlined />}
              onClick={fetchRules}
              loading={loading}
            >
              刷新
            </Button>
            <Button
              type="primary"
              icon={<PlusOutlined />}
              onClick={showAddModal}
            >
              添加CodeQL规则
            </Button>
            <Button
              icon={<PlusOutlined />}
              onClick={initializeDefaultRules}
            >
              初始化默认规则
            </Button>
          </Space>
        }
      >
        <Paragraph type="secondary" style={{ marginBottom: '24px' }}>
          在此管理 CodeQL 查询语句（QL/QLS）。点击「编辑」或「添加 CodeQL 规则」在弹窗中维护完整文本。
        </Paragraph>

        <Divider titlePlacement="left">CodeQL规则列表</Divider>

        <Table
          columns={columns}
          dataSource={rules}
          rowKey="id"
          loading={loading}
          locale={{ emptyText: '暂无 CodeQL 规则' }}
          pagination={{
            pageSize: 10,
            showSizeChanger: true,
            showTotal: (total) => `共 ${total} 条 CodeQL 规则`
          }}
        />
      </Card>
      
      {/* CodeQL规则配置说明卡片 */}
      <Card
        hoverable
        style={{ borderRadius: '8px' }}
        title={<Text strong>CodeQL规则配置说明</Text>}
      >
        <Title level={5}>规则字段说明</Title>
        <ul style={{ marginBottom: '24px' }}>
          <li>规则名称：规则的唯一标识符，用于区分不同的规则</li>
          <li>规则类型：规则所属的类别，如注入攻击、XSS等</li>
          <li>严重程度：漏洞的严重程度，分为严重、高危、中危、低危</li>
          <li>CodeQL查询语句：用于检测漏洞的CodeQL查询语句</li>
          <li>描述：规则的详细说明，包括漏洞原理和修复建议</li>
          <li>启用状态：控制规则是否在审计时生效</li>
        </ul>
        
        <Title level={5}>默认规则</Title>
        <Paragraph>
          系统提供了一些默认的CodeQL规则，包括SQL注入检测、XSS攻击检测等。
          点击"初始化默认规则"按钮可以添加这些默认规则。
        </Paragraph>
      </Card>
      
      {/* 添加/编辑规则模态框 */}
      <Modal
        title={currentRule ? '编辑CodeQL规则' : '添加CodeQL规则'}
        open={modalVisible}
        onOk={handleSave}
        onCancel={() => setModalVisible(false)}
        confirmLoading={confirmLoading}
        width={720}
      >
        <Form
          form={form}
          layout="vertical"
        >
          <Form.Item
            name="ruleName"
            label="规则名称"
            rules={[{ required: true, message: '请输入规则名称' }]}
          >
            <Input placeholder="请输入规则名称" />
          </Form.Item>
          
          <Form.Item
            name="ruleType"
            label="规则类型"
            rules={[{ required: true, message: '请选择规则类型' }]}
          >
            <Select placeholder="请选择规则类型">
              {vulnerabilityTypes.map(type => (
                <Option key={type.id} value={type.typeName}>{type.typeName}</Option>
              ))}
            </Select>
          </Form.Item>
          
          <Form.Item
            name="severity"
            label="严重程度"
            rules={[{ required: true, message: '请选择严重程度' }]}
          >
            <Select placeholder="请选择严重程度">
              {SEVERITY_LEVELS.map(level => (
                <Option key={level.value} value={level.value}>{level.label}</Option>
              ))}
            </Select>
          </Form.Item>
          
          <Form.Item
            name="codeqlQuery"
            label="CodeQL查询语句"
            rules={[
              {
                required: !currentRule,
                message: '请输入CodeQL查询语句',
              },
            ]}
            extra="完整QL或QLS文本；保存后将出现在下方CodeQL规则列表中。"
          >
            <TextArea
              rows={10}
              placeholder="请输入完整CodeQL查询语句（QL/QLS文本）"
            />
          </Form.Item>
          
          <Form.Item
            name="ruleDescription"
            label="规则描述"
          >
            <TextArea 
              rows={4} 
              placeholder="请输入规则描述，包括漏洞原理和修复建议" 
            />
          </Form.Item>
          
          <Form.Item
            name="enabled"
            label="启用状态"
            valuePropName="checked"
          >
            <Switch defaultChecked />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="CodeQL语句全文"
        open={codeqlPreviewVisible}
        onCancel={() => setCodeqlPreviewVisible(false)}
        footer={null}
        width={900}
      >
        <TextArea value={codeqlPreviewText} autoSize={{ minRows: 14, maxRows: 24 }} readOnly />
      </Modal>
    </div>
  );
};

export default CodeQlRules;