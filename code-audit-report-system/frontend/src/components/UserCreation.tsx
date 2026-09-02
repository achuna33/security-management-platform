import React, { useEffect, useState } from 'react';
import { Typography, Form, Input, Select, Button, message, Card, Tag } from 'antd';
import { useNavigate } from 'react-router-dom';
import { userApi, userBusinessLineApi, fetchBusinessLineOptions, roleApi } from '../services/api';

const { Title } = Typography;
const { Option } = Select;

const BL = '业务线（部门）';

interface RoleOption {
  roleCode: string;
  roleName: string;
}

const UserCreation: React.FC = () => {
  const [form] = Form.useForm();
  const navigate = useNavigate();
  const [allBusinessLines, setAllBusinessLines] = useState<string[]>([]);
  const [businessLines, setBusinessLines] = useState<string[]>([]);
  const [roles, setRoles] = useState<RoleOption[]>([]);

  useEffect(() => {
    fetchBusinessLineOptions()
      .then((lines) => {
        setAllBusinessLines(lines);
        if (lines.length === 0) {
          message.info(`暂无${BL}可选，请先在「${BL}管理」中添加`);
        }
      })
      .catch((e) => console.error(`加载${BL}选项失败`, e));
    roleApi
      .listRoles()
      .then((data: RoleOption[]) => setRoles(data || []))
      .catch((e) => {
        console.error('加载角色列表失败', e);
        message.error('加载角色列表失败');
      });
  }, []);

  const handleSubmit = async () => {
    try {
      const values = await form.validateFields();
      const created = await userApi.createUser(values);
      if (created?.id && businessLines.length > 0) {
        await userBusinessLineApi.replaceUserBusinessLines(created.id, businessLines);
      }
      message.success('用户创建成功');
      navigate('/users');
    } catch (error) {
      console.error('创建用户失败:', error);
      message.error('创建用户失败');
    }
  };

  const handleCancel = () => {
    navigate('/users');
  };

  return (
    <div style={{ padding: '24px' }}>
      <div style={{ marginBottom: '24px' }}>
        <Title level={2}>添加用户</Title>
      </div>

      <Form
        form={form}
        layout="vertical"
        initialValues={{ role: 'user' }}
        onFinish={handleSubmit}
        style={{ maxWidth: '500px' }}
      >
        <Form.Item
          name="username"
          label="用户名"
          rules={[{ required: true, message: '请输入用户名' }]}
        >
          <Input placeholder="请输入用户名" />
        </Form.Item>

        <Form.Item
          name="employeeNo"
          label="工号"
        >
          <Input placeholder="请输入工号（可选）" />
        </Form.Item>

        <Form.Item
          name="email"
          label="邮箱（可选）"
          rules={[{ type: 'email', message: '请输入有效邮箱' }]}
        >
          <Input placeholder="请输入邮箱（可选）" />
        </Form.Item>

        <Form.Item
          name="role"
          label="角色"
          rules={[{ required: true, message: '请选择角色' }]}
        >
          <Select placeholder="请选择角色" showSearch optionFilterProp="children">
            {roles.map((role) => (
              <Option key={role.roleCode} value={role.roleCode}>
                {role.roleName}
              </Option>
            ))}
          </Select>
        </Form.Item>

        <Form.Item
          name="password"
          label="密码"
          rules={[{ required: true, message: '请输入密码' }]}
        >
          <Input.Password placeholder="请输入密码" />
        </Form.Item>

        <Card title={`${BL}分配`} size="small" style={{ marginBottom: 16 }}>
          <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>
            {`可选，支持多选。选项来自「${BL}管理」中已登记且启用的${BL}。`}
          </Typography.Text>
          <Form.Item label={`可访问${BL}`}>
            <Select
              mode="multiple"
              showSearch
              optionFilterProp="label"
              value={businessLines}
              onChange={setBusinessLines}
              style={{ width: '100%' }}
              placeholder={`请选择一条或多条${BL}`}
              options={allBusinessLines.map((l) => ({ label: l, value: l }))}
              notFoundContent={allBusinessLines.length === 0 ? `请先在「${BL}管理」中添加${BL}` : '无匹配项'}
            />
          </Form.Item>
          {businessLines.length > 0 && (
            <div>
              {businessLines.map((line) => (
                <Tag key={line} color="blue" style={{ marginBottom: 4 }}>{line}</Tag>
              ))}
            </div>
          )}
        </Card>

        <Form.Item>
          <div style={{ display: 'flex', gap: '12px' }}>
            <Button type="primary" htmlType="submit" style={{ backgroundColor: '#6f42c1', borderColor: '#6f42c1' }}>
              创建
            </Button>
            <Button onClick={handleCancel}>
              取消
            </Button>
          </div>
        </Form.Item>
      </Form>
    </div>
  );
};

export default UserCreation;
