// @ts-nocheck
import React, { useState } from 'react';
import { Table, Button, Modal, Form, Input, Select, DatePicker, message, Tag } from 'antd';
import { PlusOutlined, EditOutlined, DeleteOutlined, SearchOutlined, SyncOutlined, DownOutlined, UpOutlined } from '@ant-design/icons';
import { taskApi } from '../services/api';
import type { ColumnType } from 'antd'; // 修复ColumnType导入
import dayjs from 'dayjs';

// 定义事项数据类型
interface Task {
  code: number;
  type: string;
  name: string;
  priority: number;
  startDate: number | null;
  dueDate: number | null;
  issueStatus: {
    id?: number;
    type: string;
    name: string;
  };
  assignee: {
    id?: number;
    status?: number;
    globalKey?: string;
    avatar?: string;
    media?: string;
    name: string;
    email?: string;
    name_pinyin?: string;
  };
  creator: {
    id?: number;
    status?: number;
    globalKey?: string;
    avatar?: string;
    media?: string;
    name: string;
    email?: string;
    name_pinyin?: string;
  };
  iteration?: {
    name: string;
  };
  createdAt: number;
  updatedAt: number;
  project?: {
    id: number;
    name: string;
    display_name: string;
    description: string;
    icon: string;
  };
  subTasks?: Array<{
    code: number;
    name: string;
    issueStatus: {
      name: string;
    };
  }>;
}

// 表单数据类型
interface TaskFormData {
  code: string;
  name: string;
  status: string;
  priority: string;
  dueDate: dayjs.Dayjs | null;
  assignee: string;
}

const TaskManagement: React.FC = () => {
  // 状态管理
  const [tasks, setTasks] = useState<Task[]>([]);
  const [isModalVisible, setIsModalVisible] = useState(false);
  const [isEditMode, setIsEditMode] = useState(false);
  const [currentTask, setCurrentTask] = useState<Task | null>(null);
  const [form] = Form.useForm<TaskFormData>();
  const [loading, setLoading] = useState(false);
  
  // 添加筛选状态
  const [filterStatus, setFilterStatus] = useState<string[]>([]);
  const [filterAssignee, setFilterAssignee] = useState<string>('全部');
  
  // 同步事项信息
  const handleSyncTasks = async () => {
    setLoading(true);
    try {
      // 调用同步API
      const response = await taskApi.syncTasks();
      console.log('同步事项信息响应:', response);
      
      // 解析响应数据
      if (response && response.data && response.data.list) {
        const tasksData = response.data.list;
        console.log('解析后的任务数据:', tasksData);
        // 检查任务数据中是否包含子任务
        tasksData.forEach((task: any) => {
          if (task.subTasks && task.subTasks.length > 0) {
            console.log('任务', task.code, '包含子任务:', task.subTasks.length, '个');
          }
        });
        setTasks(tasksData);
        message.success('事项信息同步成功');
      } else {
        message.warning('同步成功，但没有获取到事项数据');
      }
    } catch (error: any) {
      console.error('同步事项信息失败:', error);
      message.error('同步事项信息失败，请稍后重试');
    } finally {
      setLoading(false);
    }
  };

  // 获取所有唯一的处理人列表
  const getAssignees = () => {
    const assignees = Array.from(new Set(tasks.map(task => task.assignee.name)));
    return ['全部', ...assignees];
  };

  // 转换任务数据结构，将子任务转换为children属性
  const transformedTasks = tasks.map(task => {
    const transformedTask = {
      ...task,
      key: task.code,
    };
    // 检查task.subTasks是否存在并且长度大于0
    if (task.subTasks && Array.isArray(task.subTasks) && task.subTasks.length > 0) {
      transformedTask.children = task.subTasks.map(subTask => ({
        ...subTask,
        key: subTask.code,
        // 为子任务添加默认值，确保渲染时不会出错
        type: 'SUBTASK',
        priority: 2,
        startDate: null,
        dueDate: null,
        assignee: task.assignee,
        creator: task.creator,
        iteration: task.iteration,
        createdAt: task.createdAt,
        updatedAt: task.updatedAt,
        project: task.project,
      }));
    }
    return transformedTask;
  });

  // 筛选后的事项列表
  const filteredTasks = transformedTasks.filter(task => {
    // 状态筛选
    const statusMatch = filterStatus.length === 0 || filterStatus.includes(task.issueStatus.name);
    // 处理人筛选
    const assigneeMatch = filterAssignee === '全部' || task.assignee.name === filterAssignee;
    return statusMatch && assigneeMatch;
  });

  // 显示添加模态框
  const showAddModal = () => {
    setIsEditMode(false);
    setCurrentTask(null);
    form.resetFields();
    setIsModalVisible(true);
  };

  // 显示编辑模态框
  const showEditModal = (task: Task) => {
    setIsEditMode(true);
    setCurrentTask(task);
    // 填充表单数据
    form.setFieldsValue({
      code: task.code.toString(),
      name: task.name,
      status: task.issueStatus.name,
      priority: task.priority.toString(),
      dueDate: task.dueDate ? dayjs(task.dueDate) : null,
      assignee: task.assignee.name,
    });
    setIsModalVisible(true);
  };

  // 关闭模态框
  const handleCancel = () => {
    setIsModalVisible(false);
  };

  // 提交表单
  const handleOk = () => {
    form.validateFields().then(values => {
      // 转换日期格式
      const dueDate = values.dueDate ? values.dueDate.valueOf() : null; // 转换为时间戳
      const currentTime = dayjs().valueOf(); // 当前时间戳
      
      if (isEditMode && currentTask) {
        // 编辑模式：更新现有事项
        const updatedTask: Task = {
          ...currentTask,
          code: parseInt(values.code),
          name: values.name,
          priority: parseInt(values.priority),
          dueDate,
          issueStatus: {
            ...currentTask.issueStatus,
            name: values.status
          },
          assignee: {
            ...currentTask.assignee,
            name: values.assignee
          },
          updatedAt: currentTime, // 更新时间
        };
        // 模拟API更新
        setTimeout(() => {
          const updatedTasks = tasks.map(task => task.code === updatedTask.code ? updatedTask : task);
          setTasks(updatedTasks);
          setIsModalVisible(false);
          message.success('事项更新成功');
        }, 500);
      } else {
        // 添加模式：创建新事项
        // 生成唯一编码，避免删除后添加时编码重复
        const maxCode = tasks.length > 0 ? Math.max(...tasks.map(task => task.code)) : 0;
        const newTask: Task = {
          code: maxCode + 1,
          type: 'MISSION',
          name: values.name,
          priority: parseInt(values.priority),
          startDate: null,
          dueDate,
          issueStatus: {
            id: 44,
            type: 'TODO',
            name: values.status
          },
          assignee: {
            id: 2391,
            status: 2,
            globalKey: 'gaoyi',
            avatar: '',
            media: '',
            name: values.assignee,
            email: 'gaoyi@cslc.com.cn',
            name_pinyin: ''
          },
          creator: {
            id: 2391,
            status: 2,
            globalKey: 'gaoyi',
            avatar: '',
            media: '',
            name: '当前用户',
            email: 'current@user.com',
            name_pinyin: ''
          },
          createdAt: currentTime, // 创建时间
          updatedAt: currentTime, // 更新时间
          project: {
            id: 1569,
            name: 'tc_vul',
            display_name: '体彩脆弱性管理',
            description: '体彩安全风险、漏洞及其他脆弱性管理',
            icon: '/static/project_icon/scenery-version-2-5.svg'
          }
        };
        // 模拟API创建
        setTimeout(() => {
          setTasks([...tasks, newTask]);
          setIsModalVisible(false);
          message.success('事项添加成功');
        }, 500);
      }
    }).catch(errorInfo => {
      console.log('表单验证失败:', errorInfo);
    });
  };

  // 删除事项
  const handleDelete = (code: number) => {
    Modal.confirm({
      title: '确认删除',
      content: '确定要删除这条事项吗？',
      okText: '删除',
      okType: 'danger',
      cancelText: '取消',
      onOk() {
        // 模拟API删除
        setTimeout(() => {
          const updatedTasks = tasks.filter(task => task.code !== code);
          setTasks(updatedTasks);
          message.success('事项删除成功');
        }, 500);
      },
    });
  };

  // 表格列定义
  const columns: ColumnType<Task>[] = [
    Table.EXPAND_COLUMN,
    {
      title: 'ID',
      dataIndex: 'code',
      key: 'code',
      width: 80,
      sorter: (a, b) => a.code - b.code,
      render: (code) => <span style={{ fontWeight: 'bold' }}>#{code}</span>,
    },
    {
      title: '标题',
      dataIndex: 'name',
      key: 'name',
      ellipsis: { showTitle: false },
      render: (name) => {
        // 提取标签和标题文本
        let label = '';
        let titleText = name;
        if (name.includes('【')) {
          const labelMatch = name.match(/【(.*?)】/);
          if (labelMatch) {
            label = labelMatch[1];
            titleText = name.replace(labelMatch[0], '');
          }
        }
        return (
          <div>
            {label && (
              <span style={{
                display: 'inline-block',
                padding: '0 6px',
                marginRight: '8px',
                backgroundColor: '#e6f7ff',
                color: '#1890ff',
                borderRadius: '4px',
                fontSize: '12px',
              }}>
                {label}
              </span>
            )}
            <span title={name}>{titleText}</span>
          </div>
        );
      },
    },
    {
      title: '优先级',
      dataIndex: 'priority',
      key: 'priority',
      width: 80,
      filters: [
        { text: '高', value: 1 },
        { text: '中', value: 2 },
        { text: '低', value: 3 },
      ],
      onFilter: (value, record) => record.priority === value,
      render: (priority) => {
        let color = '';
        let text = '';
        if (priority === 1) { color = '#ff4d4f'; text = '紧急'; }
        if (priority === 2) { color = '#faad14'; text = '中'; }
        if (priority === 3) { color = '#52c41a'; text = '低'; }
        return (
          <span style={{
            display: 'inline-block',
            padding: '0 6px',
            backgroundColor: `${color}10`,
            color: color,
            borderRadius: '4px',
            fontSize: '12px',
            fontWeight: 'bold',
          }}>
            {text}
          </span>
        );
      },
    },
    {
      title: '状态',
      dataIndex: ['issueStatus', 'name'],
      key: 'status',
      width: 100,
      filters: [
        { text: '未开始', value: '未开始' },
        { text: '处理中', value: '处理中' },
        { text: '已完成', value: '已完成' },
      ],
      onFilter: (value, record) => record.issueStatus.name === value,
      render: (_: any, record: Task) => {
        let color = '';
        const status = record.issueStatus.name;
        if (status === '未开始') color = '#faad14';
        if (status === '处理中') color = '#1890ff';
        if (status === '已完成') color = '#52c41a';
        return (
          <span style={{
            display: 'inline-block',
            padding: '0 6px',
            backgroundColor: `${color}10`,
            color: color,
            borderRadius: '4px',
            fontSize: '12px',
          }}>
            {status}
          </span>
        );
      },
    },
    {
      title: '处理人',
      dataIndex: ['assignee', 'name'],
      key: 'assignee',
      width: 100,
      sorter: (a, b) => a.assignee.name.localeCompare(b.assignee.name),
      render: (_: any, record: Task) => (
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: '4px',
        }}>
          <div style={{
            width: '20px',
            height: '20px',
            borderRadius: '50%',
            backgroundColor: '#1890ff',
            color: 'white',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            fontSize: '10px',
          }}>
            {record.assignee.name.charAt(0)}
          </div>
          <span>{record.assignee.name}</span>
        </div>
      ),
    },
    {
      title: '创建人',
      dataIndex: ['creator', 'name'],
      key: 'creator',
      width: 100,
      sorter: (a, b) => a.creator.name.localeCompare(b.creator.name),
      render: (_: any, record: Task) => (
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: '4px',
        }}>
          <div style={{
            width: '20px',
            height: '20px',
            borderRadius: '50%',
            backgroundColor: '#722ed1',
            color: 'white',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            fontSize: '10px',
          }}>
            {record.creator.name.charAt(0)}
          </div>
          <span>{record.creator.name}</span>
        </div>
      ),
    },
    {
      title: '迭代',
      dataIndex: ['iteration', 'name'],
      key: 'iteration',
      width: 120,
      sorter: (a, b) => {
        const nameA = a.iteration?.name || '';
        const nameB = b.iteration?.name || '';
        return nameA.localeCompare(nameB);
      },
      render: (_: any, record: Task) => <span>{record.iteration?.name || '-'}</span>,
    },
    {
      title: '截止日期',
      dataIndex: 'dueDate',
      key: 'dueDate',
      width: 120,
      sorter: (a, b) => {
        if (!a.dueDate) return 1;
        if (!b.dueDate) return -1;
        return a.dueDate - b.dueDate;
      },
      render: (_: any, record: Task) => record.dueDate ? dayjs(record.dueDate).format('YYYY年MM月DD日') : '-',
    },
    {
      title: '创建时间',
      dataIndex: 'createdAt',
      key: 'createdAt',
      width: 160,
      sorter: (a, b) => a.createdAt - b.createdAt,
      render: (_: any, record: Task) => dayjs(record.createdAt).format('YYYY/MM/DD HH:mm'),
    },
    {
      title: '操作',
      key: 'action',
      width: 60,
      fixed: 'right',
      render: () => (
        <Button
          type="link"
          icon={<SyncOutlined />}
          size="small"
          onClick={handleSyncTasks}
        />
      ),
    },
  ];

  return (
    <div style={{ padding: '0', backgroundColor: '#f5f5f5', minHeight: '100vh' }}>
      <div style={{ backgroundColor: '#fff', padding: '20px', marginBottom: '20px', borderBottom: '1px solid #e8e8e8' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h1 style={{ fontSize: '20px', margin: 0, color: '#333' }}>事项管理</h1>
          <Button
            type="primary"
            icon={<SyncOutlined />}
            onClick={handleSyncTasks}
            loading={loading}
          >
            同步信息
          </Button>
        </div>
      </div>

      {/* 事项列表 */}
      <div style={{ padding: '0 20px' }}>
        <Table
          dataSource={filteredTasks}
          columns={columns}
          rowKey="code"
          loading={loading}
          pagination={{
            pageSize: 20,
            showSizeChanger: true,
            showTotal: (total) => `共 ${total} 条记录`,
          }}
          scroll={{ x: 1300 }}
          bordered={false}
          style={{ backgroundColor: '#fff', borderRadius: '8px', boxShadow: '0 2px 8px rgba(0, 0, 0, 0.09)' }}
          // 自定义展开图标
          expandIcon={(props) => {
            if (!props.expandedRowRender) {
              return null;
            }
            return (
              <span style={{ marginRight: 8, cursor: 'pointer' }}>
                {props.expanded ? <UpOutlined /> : <DownOutlined />}
              </span>
            );
          }}
          // 自定义展开行渲染
          expandedRowRender={(record) => {
            if (!record.children || record.children.length === 0) {
              return null;
            }
            return (
              <div style={{ paddingLeft: 80, borderTop: '1px solid #f0f0f0' }}>
                {record.children.map((child) => (
                  <div key={child.key} style={{ padding: '12px 0', borderBottom: '1px solid #f0f0f0' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <Tag color="blue" style={{ fontSize: '12px' }}>
                        {child.name.includes('渗透测试') ? '渗透测试' : 
                         child.name.includes('代码审计') ? '代码审计' : '子任务'}
                      </Tag>
                      <span>{child.name}</span>
                    </div>
                  </div>
                ))}
              </div>
            );
          }}
        />
      </div>
    </div>
  );
};

export default TaskManagement;