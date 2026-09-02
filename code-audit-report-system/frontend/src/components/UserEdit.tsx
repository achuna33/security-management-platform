import React, { useState, useEffect } from 'react';
import { Typography, Form, Input, Select, Button, message, Spin, Card, Tag } from 'antd';
import { useNavigate, useParams } from 'react-router-dom';
import { userBusinessLineApi, fetchBusinessLineOptions, roleApi } from '../services/api';
import { getAccessToken } from '../utils/authStorage';
import { getApiBaseUrl } from '../config/embedConfig';

const { Title } = Typography;
const { Option } = Select;

const BL = '业务线（部门）';

interface RoleOption {
  roleCode: string;
  roleName: string;
}

const UserEdit: React.FC = () => {
  const [form] = Form.useForm();
  const [loading, setLoading] = useState<boolean>(true);
  const [allBusinessLines, setAllBusinessLines] = useState<string[]>([]);
  const [businessLines, setBusinessLines] = useState<string[]>([]);
  const [roles, setRoles] = useState<RoleOption[]>([]);
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const loadUserBusinessLines = async (userId: string) => {
    let assigned: string[] = [];
    try {
      const assignment = await userBusinessLineApi.getUserBusinessLines(userId);
      assigned = assignment?.businessLines || [];
      setBusinessLines(assigned);
    } catch (e) {
      console.error(`加载用户已分配${BL}失败`, e);
      message.warning(`无法加载该用户已分配的${BL}`);
    }

    try {
      const options = await fetchBusinessLineOptions(assigned);
      setAllBusinessLines(options);
      if (options.length === 0) {
        message.info(`暂无${BL}可选，请先在「${BL}管理」中添加`);
      }
    } catch (e) {
      console.error(`加载${BL}选项失败`, e);
    }
  };

  useEffect(() => {
    roleApi
      .listRoles()
      .then((data: RoleOption[]) => setRoles(data || []))
      .catch((e) => {
        console.error('加载角色列表失败', e);
        message.error('加载角色列表失败');
      });
  }, []);

  // 加载用户信息
  useEffect(() => {
    const fetchUser = async () => {
      try {
        console.log('开始加载用户信息...');
        console.log('加载用户信息时的id:', id);
        
        if (!id) {
          console.error('ID不存在，无法加载用户信息');
          message.error('加载用户信息失败: ID不存在');
          setLoading(false);
          return;
        }
        
        setLoading(true);
        const token = getAccessToken();
        console.log('加载用户信息时的token:', token ? token.substring(0, 20) + '...' : '无token');
        
        if (!token) {
          console.error('Token不存在，无法加载用户信息');
          message.error('加载用户信息失败: Token不存在');
          setLoading(false);
          return;
        }
        
        // 直接使用后端的API地址发送请求
        const url = `${getApiBaseUrl()}/users/${id}`;
        console.log('加载用户信息的URL:', url);
        
        // 使用fetch API发送请求
        const response = await fetch(url, {
          method: 'GET',
          headers: {
            'Authorization': `Bearer ${token}`,
          },
        });
        
        console.log('加载用户信息的响应状态:', response.status);
        console.log('加载用户信息的响应状态文本:', response.statusText);
        
        // 检查响应状态
        if (!response.ok) {
          const errorText = await response.text();
          console.error('加载用户信息失败:', errorText);
          throw new Error(`加载用户信息失败: ${errorText}`);
        }
        
        // 解析响应数据
        const userData = await response.json();
        console.log('加载用户信息的响应数据:', userData);
        
        form.setFieldsValue({
          username: userData.username,
          employeeNo: userData.employeeNo,
          email: userData.email,
          role: userData.role,
          password: '',
        });
        await loadUserBusinessLines(id);
      } catch (error: any) {
        console.error('加载用户信息失败:', error);
        console.error('加载用户信息失败错误信息:', error.message);
        message.error(`加载用户信息失败: ${error.message}`);
      } finally {
        setLoading(false);
      }
    };
    
    fetchUser();
  }, [id, form]);

  // 提交表单（更新用户信息）
  const handleSubmit = async () => {
    try {
      console.log('开始处理提交...');
      console.log('URL参数id:', id);
      
      if (!id) {
        console.error('ID不存在，无法更新用户');
        message.error('更新用户失败: ID不存在');
        return;
      }
      
      // 验证ID是否是有效的数字
      if (isNaN(Number(id))) {
        console.error('ID不是有效的数字，无法更新用户');
        message.error('更新用户失败: ID不是有效的数字');
        return;
      }
      
      console.log('开始提交表单...');
      const values = await form.validateFields();
      console.log('表单验证通过，准备提交:', values);
      
      // 构建完整的请求体，确保与后端的User对象结构匹配
      const submitData: any = {
        employeeNo: values.employeeNo,
        email: values.email,
        role: values.role,
      };
      
      // 只在提供了密码时包含密码字段
      if (values.password && values.password !== '') {
        submitData.password = values.password;
      }
      
      console.log('处理后的提交数据:', submitData);
      
      // 检查localStorage中的token
      const token = getAccessToken();
      console.log('更新用户时的token:', token ? token.substring(0, 20) + '...' : '无token');
      
      if (!token) {
        console.error('Token不存在，无法更新用户');
        message.error('更新用户失败: Token不存在');
        return;
      }
      
      // 检查请求头
      const headers = {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token}`,
      };
      
      // 检查请求体
      const requestBody = JSON.stringify(submitData);
      
      // 直接使用后端的API地址发送请求
      const numericId = Number(id);
      const url = `${getApiBaseUrl()}/users/${numericId}`;
      
      // 打印请求信息
      console.log('请求URL:', url);
      console.log('转换后的ID:', numericId);
      console.log('请求方法:', 'PUT');
      console.log('请求头:', headers);
      console.log('Authorization header:', headers['Authorization']);
      console.log('请求体:', requestBody);
      console.log('开始发送请求...');
      
      // 发送请求
      const response = await fetch(url, {
        method: 'PUT',
        headers: headers,
        body: requestBody,
        credentials: 'include',
        mode: 'cors',
      });
      
      console.log('请求响应状态:', response.status);
      console.log('请求响应状态文本:', response.statusText);
      
      // 检查响应状态
      if (!response.ok) {
        // 尝试解析错误响应
        let errorMessage = '服务器返回错误';
        try {
          const errorText = await response.text();
          console.error('更新用户失败:', errorText);
          console.error('更新用户失败响应状态:', response.status);
          
          // 根据响应状态码设置不同的错误信息
          if (response.status === 404) {
            errorMessage = '用户不存在';
          } else if (response.status === 401) {
            errorMessage = '未授权，请重新登录';
          } else if (response.status === 403) {
            errorMessage = '权限不足，无法更新用户';
          } else {
            // 尝试解析JSON错误响应
            try {
              const errorData = JSON.parse(errorText);
              errorMessage = errorData.message || errorMessage;
            } catch (e) {
              // 如果不是JSON，使用原始文本
              errorMessage = errorText;
            }
          }
        } catch (e) {
          console.error('解析错误响应失败:', e);
        }
        message.error(`更新用户失败: ${errorMessage}`);
        return;
      }
      
      // 解析响应数据
      try {
        // 尝试解析响应数据
        const responseData = await response.json();
        console.log('请求响应数据:', responseData);
        
        // 检查响应数据是否有效
        if (!responseData) {
          message.error('更新用户失败: 服务器返回无效的响应数据');
          return;
        }
        
        // 检查响应数据是否包含必要的字段
        if (!responseData.id) {
          message.error('更新用户失败: 服务器返回无效的响应数据');
          return;
        }
        
        if (id) {
          await userBusinessLineApi.replaceUserBusinessLines(id, businessLines);
        }
        message.success('用户信息更新成功');
        navigate('/users');
      } catch (e) {
        console.error('解析响应数据失败:', e);
        message.error('更新用户失败: 服务器返回无效的响应数据');
        return;
      }
    } catch (error: any) {
      console.error('更新用户失败:', error);
      console.error('更新用户失败错误信息:', error.message);
      console.error('更新用户失败错误堆栈:', error.stack);
      
      // 检查错误类型并设置相应的错误信息
      let errorMessage = '更新用户失败';
      if (error.message) {
        errorMessage = error.message;
      } else if (error.toString()) {
        errorMessage = error.toString();
      }
      
      message.error(errorMessage);
    }
  };

  const handleCancel = () => {
    navigate('/users');
  };

  if (loading) {
    return (
      <div style={{ padding: '24px', display: 'flex', justifyContent: 'center', alignItems: 'center', height: '200px' }}>
        <Spin size="large" />
      </div>
    );
  }

  return (
    <div style={{ padding: '24px' }}>
      <div style={{ marginBottom: '24px' }}>
        <Title level={2}>编辑用户</Title>
      </div>

      <Form
        form={form}
        layout="vertical"
        onFinish={handleSubmit}
        style={{ maxWidth: '500px' }}
      >
        <Form.Item
          name="username"
          label="用户名"
        >
          <Input placeholder="请输入用户名" disabled />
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
          label="密码（可选）"
          rules={[{ min: 6, message: '密码长度不能少于6个字符' }]}
        >
          <Input.Password placeholder="不修改密码请留空" />
        </Form.Item>

        <Card title={`${BL}分配`} size="small" style={{ marginBottom: 16 }}>
          <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>
            {`为该用户分配可访问的${BL}（可多选）。选项来自「${BL}管理」；超级管理员不受限制。`}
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
              更新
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

export default UserEdit;
