import React, { useState, useEffect, useRef } from 'react';
import {
  Form,
  Input,
  Select,
  Button,
  Space,
  message,
  Spin,
  AutoComplete,
} from 'antd';
import axios from 'axios';

const { TextArea } = Input;

// 本地类型定义
type RepositoryFormData = any;

const { Option } = Select;

// 仓库表单组件
interface RepositoryFormProps {
  initialValues?: RepositoryFormData;
  onSubmit: (data: RepositoryFormData) => Promise<void>;
  onCancel: () => void;
  loading: boolean;
  title: string;
}

const RepositoryForm: React.FC<RepositoryFormProps> = ({
  initialValues,
  onSubmit,
  onCancel,
  loading,
  title
}) => {
  const [form] = Form.useForm();
  const [credentials, setCredentials] = useState<Array<{ id: number; purpose: string; kind: string }>>([]);
  const [loadingCredentials, setLoadingCredentials] = useState(true);
  const [existingSystems, setExistingSystems] = useState<string[]>([]);
  const [loadingSystems, setLoadingSystems] = useState(true);
  const [branchOptions, setBranchOptions] = useState<string[]>([]);
  const [branchLoading, setBranchLoading] = useState(false);
  const [branchError, setBranchError] = useState<string | null>(null);
  const branchSourceRef = useRef<{ url: string; credentialId: number | null } | null>(null);
  const repositoryUrlWatch = Form.useWatch('repositoryUrl', form);
  const credentialIdWatch = Form.useWatch('credentialId', form);

  // 获取凭证和已有系统列表
  useEffect(() => {
    const fetchData = async () => {
      // 获取凭证列表
      try {
        setLoadingCredentials(true);
        const credentialsResponse = await axios.get('/api/credentials');
        setCredentials(credentialsResponse.data);
      } catch (error) {
        console.error('获取凭证列表失败:', error);
        message.error('获取凭证列表失败');
      } finally {
        setLoadingCredentials(false);
      }

      // 获取已有系统名称列表（从仓库数据中获取）
      try {
        setLoadingSystems(true);
        const systemsResponse = await axios.get('/api/repositories/systems');
        setExistingSystems(systemsResponse.data || []);
      } catch (error) {
        console.error('获取系统列表失败:', error);
        // 不显示错误，因为可能没有数据
        setExistingSystems([]);
      } finally {
        setLoadingSystems(false);
      }
    };

    fetchData();
  }, []);

  // 当初始值变化时，重置表单
  useEffect(() => {
    if (initialValues) {
      form.setFieldsValue(initialValues);
    } else {
      form.resetFields();
    }
  }, [initialValues, form]);

  // 清空分支缓存当仓库地址或凭证改变
  useEffect(() => {
    setBranchOptions([]);
    setBranchError(null);
    branchSourceRef.current = null;
  }, [repositoryUrlWatch, credentialIdWatch]);

  // 获取分支列表
  const fetchBranchOptions = async () => {
    if (branchLoading) return;
    const repositoryUrl = (form.getFieldValue('repositoryUrl') || '').trim();
    if (!repositoryUrl) {
      setBranchError('请先输入仓库地址');
      return;
    }
    const credentialId = form.getFieldValue('credentialId') ?? null;
    const cached = branchSourceRef.current;
    if (
      cached &&
      cached.url === repositoryUrl &&
      cached.credentialId === credentialId &&
      branchOptions.length > 0
    ) {
      return;
    }
    setBranchLoading(true);
    setBranchError(null);
    try {
      const params = new URLSearchParams({ gitUrl: repositoryUrl });
      if (credentialId) {
        params.append('credentialId', String(credentialId));
      }
      const response = await axios.get<string[]>(`/api/git/branches?${params.toString()}`);
      console.log('获取分支响应:', response.data);
      const branches = Array.isArray(response.data) ? response.data : [];
      console.log('设置分支选项:', branches);
      setBranchOptions(branches);
      branchSourceRef.current = { url: repositoryUrl, credentialId };
    } catch (error: any) {
      console.error('获取分支失败:', error);
      const messageText = error.response?.data?.message || error.message || '获取Git分支失败';
      setBranchError(messageText);
      setBranchOptions([]);
    } finally {
      setBranchLoading(false);
    }
  };

  // 表单提交
  const handleSubmit = async () => {
    try {
      const values = await form.validateFields();
      await onSubmit(values);
    } catch (error) {
      console.error('表单验证失败:', error);
    }
  };

  return (
    <Form
      form={form}
      layout="vertical"
      initialValues={initialValues}
    >
      <Form.Item
        name="systemName"
        label="系统名称"
        rules={[{ required: true, message: '请输入系统名称' }]}
        help="可以使用已有系统名称或创建新系统"
      >
        <AutoComplete
          options={existingSystems.map(name => ({ value: name }))}
          placeholder="请输入或选择系统名称"
          allowClear
        >
          <Input placeholder="请输入系统名称" />
        </AutoComplete>
      </Form.Item>

      <Form.Item
        name="repositoryName"
        label="仓库名称"
        rules={[{ required: true, message: '请输入仓库名称' }]}
      >
        <Input placeholder="请输入仓库名称" />
      </Form.Item>

      <Form.Item
        name="repositoryUrl"
        label="仓库地址"
        rules={[{ required: true, message: '请输入仓库地址' }]}
        help="同一个系统中不允许重复的仓库地址"
      >
        <Input placeholder="请输入仓库地址 (例如: https://github.com/org/repo.git 或 git@github.com:org/repo.git)" />
      </Form.Item>

      <Form.Item
        name="repositoryType"
        label="仓库类型"
        rules={[{ required: true, message: '请选择仓库类型' }]}
      >
        <Select placeholder="请选择仓库类型">
          <Option value="git">Git</Option>
          <Option value="svn">SVN</Option>
        </Select>
      </Form.Item>

      <Form.Item
        name="branch"
        label="默认分支"
        rules={[{ required: true, message: '请输入或选择默认分支' }]}
        validateStatus={branchError ? 'error' : undefined}
        help={branchError || '点击输入框将自动获取远程分支，支持模糊搜索'}
      >
        <Select
          showSearch
          placeholder="请输入或选择默认分支 (例如: main, master)"
          onFocus={fetchBranchOptions}
          onDropdownVisibleChange={(open) => {
            if (open) {
              fetchBranchOptions();
            }
          }}
          disabled={!repositoryUrlWatch?.trim()}
          filterOption={(input, option) =>
            (option?.label as string)?.toLowerCase().includes(input.toLowerCase())
          }
          allowClear
          loading={branchLoading}
          notFoundContent={
            branchLoading ? (
              <Spin size="small" />
            ) : repositoryUrlWatch?.trim() ? (
              branchError || '未获取到分支'
            ) : (
              '请先输入仓库地址'
            )
          }
        >
          {branchOptions.map(branch => (
            <Option key={branch} value={branch}>
              {branch}
            </Option>
          ))}
        </Select>
      </Form.Item>

      <Form.Item
        name="credentialId"
        label="凭证"
      >
        <Select placeholder="请选择凭证 (可选)" allowClear>
          {loadingCredentials ? (
            <Option value="">
              <Spin size="small" />
              加载中...
            </Option>
          ) : (
            credentials.map(credential => (
              <Option key={credential.id} value={credential.id}>
                {credential.purpose} ({credential.kind})
              </Option>
            ))
          )}
        </Select>
      </Form.Item>

      <Form.Item
        name="description"
        label="描述"
      >
        <TextArea rows={4} placeholder="请输入仓库描述 (可选)" />
      </Form.Item>

      <Form.Item>
        <Space style={{ width: '100%', justifyContent: 'flex-end' }}>
          <Button onClick={onCancel} disabled={loading}>
            取消
          </Button>
          <Button
            type="primary"
            onClick={handleSubmit}
            loading={loading}
          >
            {title}
          </Button>
        </Space>
      </Form.Item>
    </Form>
  );
};

export default RepositoryForm;
