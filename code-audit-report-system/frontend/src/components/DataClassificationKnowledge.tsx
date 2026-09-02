import React, { useEffect, useMemo, useState } from 'react';
import { Button, Card, Descriptions, Empty, Input, Select, Space, Table, Tag, Typography, message } from 'antd';
import type { ColumnsType } from 'antd/es/table';
import { ClearOutlined, ReloadOutlined, SearchOutlined } from '@ant-design/icons';
import { dataClassificationKnowledgeApi } from '../services/api';

interface DataClassificationKnowledgeItem {
  rowNumber: number;
  firstCategory: string;
  secondCategory: string;
  secondCategoryDefinition: string;
  thirdCategory: string;
  thirdCategoryDefinition: string;
  fourthCategory: string;
  content: string;
  securityLevel: string;
  remark: string;
}

const { Title } = Typography;

const badgeStyle: React.CSSProperties = {
  minWidth: 92,
  padding: '8px 12px',
  border: '1px solid #e7edf4',
  borderRadius: 8,
  background: '#fff',
  boxShadow: '0 4px 14px rgba(18, 28, 45, 0.04)',
};

const levelColor = (level: string) => {
  if (level.includes('4') || level.includes('高')) return 'red';
  if (level.includes('3') || level.includes('中')) return 'orange';
  if (level.includes('2') || level.includes('低')) return 'green';
  return 'default';
};

const uniqueValues = (
  items: DataClassificationKnowledgeItem[],
  field: keyof DataClassificationKnowledgeItem,
) => Array.from(new Set(
  items
    .map((item) => String(item[field] || '').trim())
    .filter(Boolean),
)).sort((a, b) => a.localeCompare(b, 'zh-CN'));

const DataClassificationKnowledge: React.FC = () => {
  const [items, setItems] = useState<DataClassificationKnowledgeItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [keyword, setKeyword] = useState('');
  const [firstCategoryFilter, setFirstCategoryFilter] = useState('');
  const [secondCategoryFilter, setSecondCategoryFilter] = useState('');
  const [thirdCategoryFilter, setThirdCategoryFilter] = useState('');
  const [fourthCategoryFilter, setFourthCategoryFilter] = useState('');
  const [levelFilter, setLevelFilter] = useState('');

  const fetchItems = async () => {
    try {
      setLoading(true);
      const data = await dataClassificationKnowledgeApi.getAllEntries();
      setItems(data || []);
    } catch (error) {
      console.error('获取数据分类分级知识库失败:', error);
      message.error('获取数据分类分级知识库失败，请稍后重试');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchItems();
  }, []);

  const levelOptions = useMemo(
    () => Array.from(new Set(items.map((item) => item.securityLevel).filter(Boolean))).sort(),
    [items],
  );

  const firstCategoryOptions = useMemo(
    () => uniqueValues(items, 'firstCategory'),
    [items],
  );

  const secondCategoryOptions = useMemo(
    () => uniqueValues(
      items.filter((item) => !firstCategoryFilter || item.firstCategory === firstCategoryFilter),
      'secondCategory',
    ),
    [items, firstCategoryFilter],
  );

  const thirdCategoryOptions = useMemo(
    () => uniqueValues(
      items.filter((item) => {
        if (firstCategoryFilter && item.firstCategory !== firstCategoryFilter) return false;
        if (secondCategoryFilter && item.secondCategory !== secondCategoryFilter) return false;
        return true;
      }),
      'thirdCategory',
    ),
    [items, firstCategoryFilter, secondCategoryFilter],
  );

  const fourthCategoryOptions = useMemo(
    () => uniqueValues(
      items.filter((item) => {
        if (firstCategoryFilter && item.firstCategory !== firstCategoryFilter) return false;
        if (secondCategoryFilter && item.secondCategory !== secondCategoryFilter) return false;
        if (thirdCategoryFilter && item.thirdCategory !== thirdCategoryFilter) return false;
        return true;
      }),
      'fourthCategory',
    ),
    [items, firstCategoryFilter, secondCategoryFilter, thirdCategoryFilter],
  );

  const stats = useMemo(() => {
    const countByLevel = items.reduce<Record<string, number>>((acc, item) => {
      const key = item.securityLevel || '未标注';
      acc[key] = (acc[key] || 0) + 1;
      return acc;
    }, {});
    return { total: items.length, countByLevel };
  }, [items]);

  const filteredItems = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return items.filter((item) => {
      const firstOk = !firstCategoryFilter || item.firstCategory === firstCategoryFilter;
      const secondOk = !secondCategoryFilter || item.secondCategory === secondCategoryFilter;
      const thirdOk = !thirdCategoryFilter || item.thirdCategory === thirdCategoryFilter;
      const fourthOk = !fourthCategoryFilter || item.fourthCategory === fourthCategoryFilter;
      const levelOk = !levelFilter || item.securityLevel === levelFilter;
      const textOk = !q
        || [
          item.firstCategory,
          item.secondCategory,
          item.secondCategoryDefinition,
          item.thirdCategory,
          item.thirdCategoryDefinition,
          item.fourthCategory,
          item.content,
          item.remark,
        ]
          .filter(Boolean)
          .some((value) => value.toLowerCase().includes(q));
      return firstOk && secondOk && thirdOk && fourthOk && levelOk && textOk;
    });
  }, [
    items,
    keyword,
    firstCategoryFilter,
    secondCategoryFilter,
    thirdCategoryFilter,
    fourthCategoryFilter,
    levelFilter,
  ]);

  const resetFilters = () => {
    setKeyword('');
    setFirstCategoryFilter('');
    setSecondCategoryFilter('');
    setThirdCategoryFilter('');
    setFourthCategoryFilter('');
    setLevelFilter('');
  };

  const columns: ColumnsType<DataClassificationKnowledgeItem> = [
    { title: '一级分类', dataIndex: 'firstCategory', key: 'firstCategory', width: 140, ellipsis: true },
    { title: '二级分类', dataIndex: 'secondCategory', key: 'secondCategory', width: 140, ellipsis: true },
    { title: '三级分类', dataIndex: 'thirdCategory', key: 'thirdCategory', width: 160, ellipsis: true },
    { title: '四级子类', dataIndex: 'fourthCategory', key: 'fourthCategory', width: 180, ellipsis: true },
    { title: '内容', dataIndex: 'content', key: 'content', ellipsis: true },
    {
      title: '安全级别',
      dataIndex: 'securityLevel',
      key: 'securityLevel',
      width: 110,
      render: (value: string) => <Tag color={levelColor(value)}>{value || '未标注'}</Tag>,
    },
    { title: '备注', dataIndex: 'remark', key: 'remark', width: 130, ellipsis: true },
  ];

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', gap: 16, marginBottom: 16 }}>
        <div>
          <Title level={2} style={{ margin: 0 }}>数据分类分级知识库</Title>
        </div>
        <Space size={12} wrap>
          <div style={badgeStyle}>
            <div style={{ fontSize: 12, color: '#6b7280' }}>总条目</div>
            <div style={{ fontSize: 20, fontWeight: 600 }}>{stats.total}</div>
          </div>
          {levelOptions.slice(0, 3).map((level) => (
            <div key={level} style={badgeStyle}>
              <div style={{ fontSize: 12, color: '#6b7280' }}>{level || '未标注'}</div>
              <div style={{ fontSize: 20, fontWeight: 600 }}>{stats.countByLevel[level] || 0}</div>
            </div>
          ))}
        </Space>
      </div>

      <Card style={{ marginBottom: 16 }} bodyStyle={{ paddingBottom: 12 }}>
        <Space wrap size={12}>
          <Input
            allowClear
            prefix={<SearchOutlined />}
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            placeholder="搜索分类、定义、内容或备注"
            style={{ width: 300 }}
          />
          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            value={firstCategoryFilter || undefined}
            onChange={(value) => {
              setFirstCategoryFilter(value || '');
              setSecondCategoryFilter('');
              setThirdCategoryFilter('');
              setFourthCategoryFilter('');
            }}
            placeholder="一级分类"
            style={{ width: 160 }}
            options={firstCategoryOptions.map((value) => ({ value, label: value }))}
          />
          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            value={secondCategoryFilter || undefined}
            onChange={(value) => {
              setSecondCategoryFilter(value || '');
              setThirdCategoryFilter('');
              setFourthCategoryFilter('');
            }}
            placeholder="二级分类"
            style={{ width: 160 }}
            options={secondCategoryOptions.map((value) => ({ value, label: value }))}
          />
          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            value={thirdCategoryFilter || undefined}
            onChange={(value) => {
              setThirdCategoryFilter(value || '');
              setFourthCategoryFilter('');
            }}
            placeholder="三级分类"
            style={{ width: 180 }}
            options={thirdCategoryOptions.map((value) => ({ value, label: value }))}
          />
          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            value={fourthCategoryFilter || undefined}
            onChange={(value) => setFourthCategoryFilter(value || '')}
            placeholder="四级子类"
            style={{ width: 180 }}
            options={fourthCategoryOptions.map((value) => ({ value, label: value }))}
          />
          <Select
            allowClear
            value={levelFilter || undefined}
            onChange={(value) => setLevelFilter(value || '')}
            placeholder="筛选安全级别"
            style={{ width: 180 }}
            options={levelOptions.map((level) => ({ value: level, label: level }))}
          />
          <Button icon={<ClearOutlined />} onClick={resetFilters}>
            重置
          </Button>
          <Button icon={<ReloadOutlined />} onClick={fetchItems} loading={loading}>
            刷新
          </Button>
        </Space>
      </Card>

      <Card>
        <Table<DataClassificationKnowledgeItem>
          columns={columns}
          dataSource={filteredItems}
          rowKey="rowNumber"
          loading={loading}
          pagination={{ pageSize: 12, showSizeChanger: false }}
          scroll={{ x: 1180 }}
          expandable={{
            expandedRowRender: (record) => (
              <Descriptions size="small" column={2} bordered>
                <Descriptions.Item label="一级分类">{record.firstCategory || '-'}</Descriptions.Item>
                <Descriptions.Item label="二级分类">{record.secondCategory || '-'}</Descriptions.Item>
                <Descriptions.Item label="二级定义" span={2}>{record.secondCategoryDefinition || '-'}</Descriptions.Item>
                <Descriptions.Item label="三级分类">{record.thirdCategory || '-'}</Descriptions.Item>
                <Descriptions.Item label="三级定义" span={2}>{record.thirdCategoryDefinition || '-'}</Descriptions.Item>
                <Descriptions.Item label="四级子类">{record.fourthCategory || '-'}</Descriptions.Item>
                <Descriptions.Item label="内容说明" span={2}>{record.content || '-'}</Descriptions.Item>
                <Descriptions.Item label="安全级别">{record.securityLevel || '-'}</Descriptions.Item>
                <Descriptions.Item label="备注" span={2}>{record.remark || '-'}</Descriptions.Item>
              </Descriptions>
            ),
            rowExpandable: (record) => Boolean(
              record.secondCategoryDefinition
              || record.thirdCategoryDefinition
              || record.content
              || record.remark,
            ),
          }}
          locale={{
            emptyText: loading ? <Empty description="正在加载" /> : <Empty description="暂无匹配数据" />,
          }}
        />
      </Card>
    </div>
  );
};

export default DataClassificationKnowledge;
