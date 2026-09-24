import React, { useCallback, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Button, Card, Col, Input, Modal, Row, Select, Space, Table, Tabs, Tag, Typography, message,
} from 'antd';
import { EyeOutlined, ReloadOutlined, UserAddOutlined } from '@ant-design/icons';
import dayjs from 'dayjs';
import { approvalApi, userApi, vulnerabilityApi } from '../services/api';
import { DISCOVERY_TYPES } from '../config/discoveryTypes';
import { VulnerabilitySlaFlowMini } from './common/VulnerabilitySlaFlow';
import { useActionPermissions } from '../hooks/useActionPermissions';

const { Title, Text } = Typography;

interface VulnerabilityItem {
  id: string;
  name: string;
  systemName: string;
  subsystemName?: string;
  systemVersion: string;
  type: string;
  discoveryType?: string;
  severity: string;
  status: string;
  dueDate?: string;
  assigneeId?: number;
}

interface UserOption {
  id: string;
  username: string;
}

interface UserOptionResponse {
  id: string | number;
  username: string;
}

interface MyCount {
  assigned: number;
  inProgress: number;
  pendingVerify: number;
  overdue: number;
  totalActive: number;
}

const STATUS_CONFIG: Record<string, { label: string; color: string }> = {
  open: { label: '待修复', color: 'red' },
  in_progress: { label: '修复中', color: 'orange' },
  pending_verify: { label: '待验证', color: 'blue' },
  closed: { label: '已关闭', color: 'green' },
  ignored: { label: '已忽略', color: 'default' },
};

const SEVERITY_COLORS: Record<string, string> = {
  '严重': '#fa0000',
  '高危': '#fa541c',
  '中危': '#faad14',
  '低危': '#52c41a',
};

const MyVulnerabilities: React.FC = () => {
  const navigate = useNavigate();
  const { canAssignVulnerabilities } = useActionPermissions();
  const [pageTab, setPageTab] = useState('vulns');
  const [myRequests, setMyRequests] = useState<any[]>([]);
  const [requestsLoading, setRequestsLoading] = useState(false);
  const [activeTab, setActiveTab] = useState('assigned');
  const [statusFilter, setStatusFilter] = useState('');
  const [searchText, setSearchText] = useState('');
  const [overdueOnly, setOverdueOnly] = useState(false);
  const [discoveryTypeFilter, setDiscoveryTypeFilter] = useState('');
  const [vulnerabilities, setVulnerabilities] = useState<VulnerabilityItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [currentPage, setCurrentPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const [totalElements, setTotalElements] = useState(0);
  const [requestPage, setRequestPage] = useState(1);
  const [requestPageSize, setRequestPageSize] = useState(10);
  const [requestTotal, setRequestTotal] = useState(0);
  const [users, setUsers] = useState<UserOption[]>([]);
  const [assignTarget, setAssignTarget] = useState<VulnerabilityItem | null>(null);
  const [selectedAssigneeId, setSelectedAssigneeId] = useState<string>();
  const [assignLoading, setAssignLoading] = useState(false);
  const [counts, setCounts] = useState<MyCount>({
    assigned: 0, inProgress: 0, pendingVerify: 0, overdue: 0, totalActive: 0,
  });

  const normalize = (raw: any): VulnerabilityItem => ({
    ...raw,
    id: raw?.id != null ? String(raw.id) : '',
    status: raw?.status || 'open',
  });

  const fetchMyRequests = useCallback(async () => {
    setRequestsLoading(true);
    try {
      const data = await approvalApi.getMyRequests({
        page: requestPage - 1,
        size: requestPageSize,
      });
      setMyRequests(data?.content || []);
      setRequestTotal(data?.totalElements || 0);
    } catch (error: any) {
      message.error(error.message || '加载申请记录失败');
    } finally {
      setRequestsLoading(false);
    }
  }, [requestPage, requestPageSize]);

  useEffect(() => {
    if (pageTab === 'requests') {
      fetchMyRequests();
    }
  }, [pageTab, fetchMyRequests]);

  const fetchCounts = useCallback(async () => {
    try {
      const data = await vulnerabilityApi.getMyVulnerabilityCount(discoveryTypeFilter || undefined);
      setCounts(data);
    } catch {
      // ignore
    }
  }, [discoveryTypeFilter]);

  const fetchList = useCallback(async () => {
    setLoading(true);
    try {
      const data = await vulnerabilityApi.getMyVulnerabilities({
        tab: activeTab,
        status: statusFilter || undefined,
        search: searchText || undefined,
        overdueOnly: overdueOnly || undefined,
        discoveryType: discoveryTypeFilter || undefined,
        page: currentPage - 1,
        size: pageSize,
      });
      setVulnerabilities((data.content || []).map(normalize));
      setTotalElements(data.totalElements || 0);
    } catch (error: any) {
      message.error(error.message || '加载漏洞列表失败');
    } finally {
      setLoading(false);
    }
  }, [activeTab, statusFilter, searchText, overdueOnly, discoveryTypeFilter, currentPage, pageSize]);

  useEffect(() => {
    if (pageTab === 'vulns') {
      fetchList();
      fetchCounts();
    }
  }, [pageTab, fetchList, fetchCounts]);

  useEffect(() => {
    userApi.getUserOptions()
      .then((data: UserOptionResponse[]) => {
        setUsers((data || []).map((user) => ({
          id: String(user.id),
          username: user.username,
        })));
      })
      .catch((error: unknown) => {
        message.error(error instanceof Error ? error.message : '加载处理人失败');
      });
  }, []);

  const resolveAssigneeName = (assigneeId?: number) => {
    if (assigneeId == null) return null;
    const matched = users.find((user) => String(user.id) === String(assigneeId));
    return matched?.username || `用户 #${assigneeId}`;
  };

  const openAssignModal = (record: VulnerabilityItem) => {
    setAssignTarget(record);
    setSelectedAssigneeId(record.assigneeId != null ? String(record.assigneeId) : undefined);
  };

  const closeAssignModal = () => {
    if (assignLoading) return;
    setAssignTarget(null);
    setSelectedAssigneeId(undefined);
  };

  const handleAssign = async () => {
    if (!assignTarget || !selectedAssigneeId) {
      message.warning('请选择处理人');
      return;
    }
    setAssignLoading(true);
    try {
      await vulnerabilityApi.assignVulnerability(
        assignTarget.id,
        Number(selectedAssigneeId),
        '从我的漏洞指派修复',
      );
      message.success('指派成功');
      setAssignTarget(null);
      setSelectedAssigneeId(undefined);
      await Promise.all([fetchList(), fetchCounts()]);
    } catch (error: unknown) {
      message.error(error instanceof Error ? error.message : '指派失败');
    } finally {
      setAssignLoading(false);
    }
  };

  const isOverdue = (dueDate?: string) => {
    if (!dueDate) return false;
    const parsed = dayjs(dueDate, 'YYYY年MM月DD日');
    return parsed.isValid() && parsed.isBefore(dayjs(), 'day');
  };

  const columns = [
    {
      title: '漏洞名称',
      dataIndex: 'name',
      key: 'name',
      render: (name: string, record: VulnerabilityItem) => (
        <Button type="link" style={{ padding: 0, fontWeight: 500 }} onClick={() => navigate(`/vulnerabilities/${record.id}`)}>
          {name}
        </Button>
      ),
    },
    {
      title: '系统',
      key: 'system',
      render: (_: unknown, record: VulnerabilityItem) => {
        const systemContext = [record.subsystemName, record.systemVersion]
          .filter((value) => typeof value === 'string' && value.trim())
          .join(' / ');
        return (
          <div>
            <div>{record.systemName || '-'}</div>
            {systemContext && (
              <Text type="secondary" style={{ fontSize: 12 }}>{systemContext}</Text>
            )}
          </div>
        );
      },
    },
    {
      title: '危害等级',
      dataIndex: 'severity',
      key: 'severity',
      render: (severity: string) => (
        <Tag color={SEVERITY_COLORS[severity] || 'default'}>{severity}</Tag>
      ),
    },
    {
      title: '来源',
      dataIndex: 'discoveryType',
      key: 'discoveryType',
      width: 110,
      render: (value?: string) => (value ? <Tag>{value}</Tag> : <Text type="secondary">-</Text>),
    },
    {
      title: '状态',
      dataIndex: 'status',
      key: 'status',
      render: (status: string) => {
        const cfg = STATUS_CONFIG[status] || { label: status, color: 'default' };
        return <Tag color={cfg.color}>{cfg.label}</Tag>;
      },
    },
    {
      title: '当前处理人',
      dataIndex: 'assigneeId',
      key: 'assignee',
      width: 130,
      render: (assigneeId?: number) => (
        resolveAssigneeName(assigneeId) || <Text type="secondary">未指派</Text>
      ),
    },
    {
      title: 'SLA / 进度',
      key: 'sla',
      width: 140,
      render: (_: unknown, record: VulnerabilityItem) => (
        <div>
          <VulnerabilitySlaFlowMini status={record.status} />
          <div style={{ marginTop: 4, fontSize: 12 }}>
            {record.dueDate ? (
              <Text type={isOverdue(record.dueDate) ? 'danger' : 'secondary'}>
                {record.dueDate}{isOverdue(record.dueDate) ? ' 超期' : ''}
              </Text>
            ) : (
              <Text type="secondary">-</Text>
            )}
          </div>
        </div>
      ),
    },
    {
      title: '操作',
      key: 'action',
      width: canAssignVulnerabilities ? 180 : 100,
      render: (_: unknown, record: VulnerabilityItem) => (
        <Space size={4}>
          {canAssignVulnerabilities && record.status !== 'closed' && record.status !== 'ignored' && (
            <Button type="text" icon={<UserAddOutlined />} onClick={() => openAssignModal(record)}>
              指派
            </Button>
          )}
          <Button type="text" icon={<EyeOutlined />} onClick={() => navigate(`/vulnerabilities/${record.id}`)}>
            详情
          </Button>
        </Space>
      ),
    },
  ];

  const statCards = [
    { title: '待修复', value: counts.assigned, color: '#ff4d4f' },
    { title: '修复中', value: counts.inProgress, color: '#faad14' },
    { title: '待验证', value: counts.pendingVerify, color: '#1890ff' },
    { title: '已超期', value: counts.overdue, color: '#cf1322' },
  ];

  return (
    <div style={{ padding: 24 }}>
      <Title level={4} style={{ marginBottom: 24 }}>我的漏洞</Title>

      <Tabs
        activeKey={pageTab}
        onChange={setPageTab}
        style={{ marginBottom: 16 }}
        items={[
          { key: 'vulns', label: '漏洞工作台' },
          { key: 'requests', label: '我的申请' },
        ]}
      />

      {pageTab === 'requests' ? (
        <Card>
          <Table
            rowKey="id"
            loading={requestsLoading}
            dataSource={myRequests}
            pagination={{
              current: requestPage,
              pageSize: requestPageSize,
              total: requestTotal,
              onChange: (page, size) => { setRequestPage(page); setRequestPageSize(size); },
              showTotal: (total) => `共 ${total} 条`,
            }}
            columns={[
              {
                title: '漏洞名称',
                dataIndex: 'vulnerabilityName',
                render: (name: string, record: any) => (
                  <Button type="link" style={{ padding: 0 }} onClick={() => navigate(`/vulnerabilities/${record.vulnerabilityId}`)}>
                    {name}
                  </Button>
                ),
              },
              { title: '申请类型', dataIndex: 'requestTypeLabel' },
              {
                title: '状态',
                dataIndex: 'status',
                render: (s: string) => {
                  const map: Record<string, string> = { pending: '待审批', approved: '已通过', rejected: '已驳回' };
                  return map[s] || s;
                },
              },
              { title: '原因', dataIndex: 'reason', ellipsis: true },
              { title: '审批意见', dataIndex: 'reviewComment', render: (c: string) => c || '-' },
              {
                title: '申请时间',
                dataIndex: 'createdAt',
                render: (d: string) => d ? dayjs(d).format('YYYY-MM-DD HH:mm') : '-',
              },
            ]}
          />
        </Card>
      ) : (
        <>
          <Row gutter={16} style={{ marginBottom: 24 }}>
            {statCards.map((card) => (
              <Col xs={12} sm={6} key={card.title}>
                <Card size="small">
                  <div style={{ color: '#666', fontSize: 14 }}>{card.title}</div>
                  <div style={{ fontSize: 28, fontWeight: 700, color: card.color, marginTop: 8 }}>{card.value}</div>
                </Card>
              </Col>
            ))}
          </Row>

          <Card style={{ marginBottom: 16 }}>
            <Tabs
              activeKey={activeTab}
              onChange={(key) => { setActiveTab(key); setCurrentPage(1); }}
              items={[
                { key: 'assigned', label: '分配给我' },
                { key: 'owned', label: '我负责的系统' },
                { key: 'all', label: '业务线（部门）全部' },
              ]}
            />
            <Space style={{ marginBottom: 16 }} wrap>
              <Input.Search
                placeholder="搜索漏洞/系统/版本/类型"
                allowClear
                style={{ width: 260 }}
                value={searchText}
                onChange={(e) => { setSearchText(e.target.value); setCurrentPage(1); }}
              />
              <Select
                style={{ width: 150 }}
                value={discoveryTypeFilter}
                onChange={(value) => { setDiscoveryTypeFilter(value); setCurrentPage(1); }}
                options={[
                  { value: '', label: '全部来源' },
                  ...DISCOVERY_TYPES.map((item) => ({ value: item.value, label: item.label })),
                ]}
              />
              <Button type={statusFilter === '' ? 'primary' : 'default'} onClick={() => { setStatusFilter(''); setCurrentPage(1); }}>
                进行中
              </Button>
              <Button type={statusFilter === 'open' ? 'primary' : 'default'} onClick={() => { setStatusFilter('open'); setCurrentPage(1); }}>
                待修复
              </Button>
              <Button type={statusFilter === 'in_progress' ? 'primary' : 'default'} onClick={() => { setStatusFilter('in_progress'); setCurrentPage(1); }}>
                修复中
              </Button>
              <Button type={statusFilter === 'pending_verify' ? 'primary' : 'default'} onClick={() => { setStatusFilter('pending_verify'); setCurrentPage(1); }}>
                待验证
              </Button>
              <Button type={overdueOnly ? 'primary' : 'default'} onClick={() => { setOverdueOnly((prev) => !prev); setCurrentPage(1); }}>
                仅看超期
              </Button>
              <Button icon={<ReloadOutlined />} onClick={() => { fetchList(); fetchCounts(); }} loading={loading}>
                刷新
              </Button>
            </Space>
          </Card>

          <Card>
            <Table
              rowKey="id"
              columns={columns}
              dataSource={vulnerabilities}
              loading={loading}
              pagination={{
                current: currentPage,
                pageSize,
                total: totalElements,
                onChange: (page, size) => { setCurrentPage(page); setPageSize(size); },
                showTotal: (total) => `共 ${total} 条`,
              }}
            />
          </Card>

          <Modal
            title="指派漏洞"
            open={!!assignTarget}
            okText="确认指派"
            cancelText="取消"
            confirmLoading={assignLoading}
            okButtonProps={{ disabled: !selectedAssigneeId }}
            onOk={handleAssign}
            onCancel={closeAssignModal}
            destroyOnHidden
          >
            <div style={{ marginBottom: 16 }}>
              <Text type="secondary">漏洞</Text>
              <div style={{ marginTop: 4, fontWeight: 500 }}>{assignTarget?.name}</div>
            </div>
            <div>
              <Text type="secondary">处理人</Text>
              <Select
                showSearch
                autoFocus
                placeholder="搜索并选择处理人"
                style={{ width: '100%', marginTop: 8 }}
                value={selectedAssigneeId}
                options={users.map((user) => ({ value: user.id, label: user.username }))}
                optionFilterProp="label"
                loading={assignLoading}
                disabled={assignLoading}
                onChange={setSelectedAssigneeId}
              />
            </div>
          </Modal>
        </>
      )}
    </div>
  );
};

export default MyVulnerabilities;
