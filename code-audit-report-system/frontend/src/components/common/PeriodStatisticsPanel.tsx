import React, { useState, useEffect, useMemo, useCallback } from 'react';
import {
  Card,
  DatePicker,
  Button,
  Table,
  Statistic,
  Row,
  Col,
  Spin,
  Tag,
  Badge,
  Typography,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { SearchOutlined, ClockCircleOutlined } from '@ant-design/icons';
import dayjs, { Dayjs } from 'dayjs';
import { useNavigate } from 'react-router-dom';
import { statisticsApi } from '../../services/api';

const { RangePicker } = DatePicker;
const { Text } = Typography;

export interface PeriodVulnerabilityItem {
  id: string;
  systemName: string;
  systemVersion?: string;
  name: string;
  severity: string;
  type: string;
  discoveryDate: string;
  discoveryType?: string;
  status?: string;
  statusLabel?: string;
  fixStatus?: string;
  vulContent?: string;
  systemOwner?: string;
}

export interface PeriodRequirementItem {
  id: number;
  name: string;
  systemName?: string;
  businessLine?: string;
  status: string;
  result?: string;
  reviewerName?: string;
  createdAt: string;
  reviewNotes?: string;
}

interface PeriodStatisticsData {
  dateRange: { start: string; end: string };
  vulnerabilityCount: number;
  requirementCount: number;
  vulnerabilities: PeriodVulnerabilityItem[];
  requirements: PeriodRequirementItem[];
}

export const defaultPeriodRange = (): [Dayjs, Dayjs] => {
  const end = dayjs();
  return [end.subtract(6, 'day'), end];
};

const formatDateTime = (value?: string) => {
  if (!value) return '-';
  const d = dayjs(value);
  return d.isValid() ? d.format('YYYY-MM-DD HH:mm') : value;
};

const severityColor = (severity?: string) => {
  if (!severity) return 'default';
  if (['严重', '高', '高危'].includes(severity)) return 'red';
  if (['中', '中危'].includes(severity)) return 'gold';
  return 'green';
};

const vulnerabilityStatusColor = (status?: string) => {
  if (status === 'closed') return 'green';
  if (status === 'in_progress') return 'orange';
  if (status === 'pending_verify') return 'blue';
  if (status === 'ignored') return 'default';
  return 'red';
};

const buildVulnerabilityColumns = (navigate: (path: string) => void): ColumnsType<PeriodVulnerabilityItem> => [
  { title: '序号', key: 'index', width: 60, render: (_: unknown, __: unknown, index: number) => index + 1 },
  { title: '系统', dataIndex: 'systemName', key: 'systemName', width: 130, ellipsis: true },
  { title: '版本', dataIndex: 'systemVersion', key: 'systemVersion', width: 90, ellipsis: true },
  {
    title: '漏洞名称',
    dataIndex: 'name',
    key: 'name',
    width: 150,
    ellipsis: true,
    render: (name: string, record: PeriodVulnerabilityItem | PeriodRequirementItem) => (
      <Button
        type="link"
        style={{ padding: 0, height: 'auto' }}
        onClick={(e) => {
          e.stopPropagation();
          navigate(`/vulnerabilities/${(record as PeriodVulnerabilityItem).id}`);
        }}
      >
        {name}
      </Button>
    ),
  },
  {
    title: '危害等级',
    dataIndex: 'severity',
    key: 'severity',
    width: 90,
    render: (text: string) => <Tag color={severityColor(text)}>{text || '-'}</Tag>,
  },
  { title: '类型', dataIndex: 'type', key: 'type', width: 90, ellipsis: true },
  { title: '发现时间', dataIndex: 'discoveryDate', key: 'discoveryDate', width: 120 },
  { title: '发现类型', dataIndex: 'discoveryType', key: 'discoveryType', width: 90 },
  {
    title: '跟踪状态',
    dataIndex: 'statusLabel',
    key: 'statusLabel',
    width: 100,
    render: (_: string, record: PeriodVulnerabilityItem) => (
      <Tag color={vulnerabilityStatusColor(record.status)}>
        {record.statusLabel || record.fixStatus || record.status || '-'}
      </Tag>
    ),
  },
  {
    title: '漏洞内容',
    dataIndex: 'vulContent',
    key: 'vulContent',
    ellipsis: true,
    render: (text: string) => text || '-',
  },
  { title: '系统负责人', dataIndex: 'systemOwner', key: 'systemOwner', width: 100, ellipsis: true },
  {
    title: '操作',
    key: 'action',
    width: 90,
    fixed: 'right' as const,
    render: (_: unknown, record: PeriodVulnerabilityItem | PeriodRequirementItem) => (
      <Button
        type="link"
        size="small"
        onClick={(e) => {
          e.stopPropagation();
          navigate(`/vulnerabilities/${(record as PeriodVulnerabilityItem).id}`);
        }}
      >
        查看详情
      </Button>
    ),
  },
];

const requirementColumns: ColumnsType<PeriodRequirementItem> = [
  { title: '序号', key: 'index', width: 60, render: (_: unknown, __: unknown, index: number) => index + 1 },
  { title: '需求名称', dataIndex: 'name', key: 'name', width: 160, ellipsis: true },
  { title: '业务线（部门）', dataIndex: 'businessLine', key: 'businessLine', width: 110, ellipsis: true },
  { title: '系统', dataIndex: 'systemName', key: 'systemName', width: 130, ellipsis: true },
  {
    title: '状态',
    dataIndex: 'status',
    key: 'status',
    width: 90,
    render: (status: string) => {
      if (status === 'in_progress') return <Badge status="processing" text="进行中" />;
      if (status === 'completed') return <Badge status="success" text="已完成" />;
      return status || '-';
    },
  },
  { title: '是否涉及安全需求', dataIndex: 'result', key: 'result', width: 130, ellipsis: true },
  { title: '评审人', dataIndex: 'reviewerName', key: 'reviewerName', width: 90 },
  {
    title: '创建时间',
    dataIndex: 'createdAt',
    key: 'createdAt',
    width: 155,
    render: (text: string) => formatDateTime(text),
  },
  {
    title: '评审意见',
    dataIndex: 'reviewNotes',
    key: 'reviewNotes',
    ellipsis: true,
    render: (text: string) => text || '-',
  },
];

interface PeriodStatisticsPanelProps {
  mode: 'vulnerabilities' | 'requirements';
  /** 客户端二次筛选（如页面已有系统名、业务线筛选） */
  filterItem?: (item: PeriodVulnerabilityItem | PeriodRequirementItem) => boolean;
  /** 外部触发刷新（如搜索条件变化时传入递增 key） */
  refreshKey?: number | string;
  style?: React.CSSProperties;
}

const PeriodStatisticsPanel: React.FC<PeriodStatisticsPanelProps> = ({
  mode,
  filterItem,
  refreshKey,
  style,
}) => {
  const navigate = useNavigate();
  const [dateRange, setDateRange] = useState<[Dayjs, Dayjs]>(defaultPeriodRange);
  const [loading, setLoading] = useState(false);
  const [data, setData] = useState<PeriodStatisticsData | null>(null);

  const fetchStatistics = async (range?: [Dayjs, Dayjs]) => {
    const [start, end] = range || dateRange;
    if (!start || !end) return;
    setLoading(true);
    try {
      const result = await statisticsApi.getPeriodStatistics(
        start.format('YYYY-MM-DD'),
        end.format('YYYY-MM-DD')
      );
      setData(result);
    } catch (error) {
      console.error('时段统计加载失败:', error);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStatistics(dateRange);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshKey]);

  const vulnerabilityItems = useMemo(() => {
    if (!data) return [];
    const list = data.vulnerabilities;
    if (!filterItem) return list;
    return list.filter((item) => filterItem(item));
  }, [data, filterItem]);

  const requirementItems = useMemo(() => {
    if (!data) return [];
    const list = data.requirements;
    if (!filterItem) return list;
    return list.filter((item) => filterItem(item));
  }, [data, filterItem]);

  const title = mode === 'vulnerabilities' ? '时段内新增漏洞' : '时段内新增需求评审';
  const countLabel = mode === 'vulnerabilities' ? '新增漏洞' : '新增需求评审';
  const itemCount = mode === 'vulnerabilities' ? vulnerabilityItems.length : requirementItems.length;

  const vulnerabilityColumns = useMemo(() => buildVulnerabilityColumns(navigate), [navigate]);

  const handleVulnRowClick = useCallback((record: PeriodVulnerabilityItem) => {
    if (record.id) {
      navigate(`/vulnerabilities/${record.id}`);
    }
  }, [navigate]);

  return (
    <Card
      size="small"
      style={{ marginBottom: 24, ...style }}
      title={
        <span>
          <ClockCircleOutlined style={{ marginRight: 8, color: '#1890ff' }} />
          {title}
        </span>
      }
    >
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 16, marginBottom: 16 }}>
        <Text strong>统计时间：</Text>
        <RangePicker
          value={dateRange}
          onChange={(dates) => {
            if (dates?.[0] && dates?.[1]) {
              setDateRange([dates[0], dates[1]]);
            }
          }}
          format="YYYY-MM-DD"
          allowClear={false}
        />
        <Button type="primary" icon={<SearchOutlined />} loading={loading} onClick={() => fetchStatistics()}>
          查询
        </Button>
        {data?.dateRange && (
          <Text type="secondary">
            {data.dateRange.start} 至 {data.dateRange.end}
          </Text>
        )}
      </div>

      <Spin spinning={loading}>
        <Row gutter={16} style={{ marginBottom: 16 }}>
          <Col>
            <Statistic title={countLabel} value={itemCount} />
          </Col>
        </Row>
        {mode === 'vulnerabilities' ? (
          <Table<PeriodVulnerabilityItem>
            columns={vulnerabilityColumns}
            dataSource={vulnerabilityItems}
            rowKey="id"
            pagination={{ pageSize: 10, showSizeChanger: true, size: 'small' }}
            scroll={{ x: 1200 }}
            size="small"
            onRow={(record) => ({
              onClick: () => handleVulnRowClick(record),
              style: { cursor: 'pointer' },
            })}
            locale={{ emptyText: '该时段内无新增漏洞' }}
          />
        ) : (
          <Table<PeriodRequirementItem>
            columns={requirementColumns}
            dataSource={requirementItems}
            rowKey="id"
            pagination={{ pageSize: 10, showSizeChanger: true, size: 'small' }}
            scroll={{ x: 1000 }}
            size="small"
            locale={{ emptyText: '该时段内无新增需求评审' }}
          />
        )}
      </Spin>
    </Card>
  );
};

export default PeriodStatisticsPanel;
