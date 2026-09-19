import React, { useEffect, useMemo, useState } from 'react';
import {
  Button, Card, Form, Input, Modal, Radio, Space, Table, Tabs, Tag, Typography, Upload, message,
} from 'antd';
import type { UploadProps } from 'antd';
import { DatabaseOutlined, DownloadOutlined, ReloadOutlined, UploadOutlined } from '@ant-design/icons';
import { hostAssetApi } from '../services/api';
import { useActionPermissions } from '../hooks/useActionPermissions';

const { Text, Paragraph } = Typography;

type ImportMode = 'create' | 'overwrite';
type AssetTabKey = 'host' | 'container';

interface HostAsset {
  id: number;
  name: string;
  mainIp?: string;
  env?: string;
  centerName?: string;
  teamName?: string;
  systemName?: string;
  subSystemName?: string;
  systemNumber?: string;
  developmentSupportPersonnel?: string;
  namespaceName?: string;
  application?: string;
  serviceName?: string;
  deployment?: string;
  containerGroup?: string;
  cpu?: string;
  memory?: string;
  imageRef?: string;
  containerCreatedAt?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface HostSearchParams {
  name?: string;
  mainIp?: string;
  env?: string;
  centerName?: string;
  teamName?: string;
  systemName?: string;
  subSystemName?: string;
  systemNumber?: string;
  developmentSupportPersonnel?: string;
}

const isContainerAsset = (asset: HostAsset) => Boolean(
  asset.containerGroup
  || asset.namespaceName
  || asset.imageRef
  || asset.application
  || asset.serviceName
  || asset.deployment,
);

const HostAssetManagement: React.FC = () => {
  const {
    loaded,
    canImportHostAssets,
    canImportCreateHostAssets,
    canImportOverwriteHostAssets,
  } = useActionPermissions();
  const [hostForm] = Form.useForm<HostSearchParams>();
  const [containerSearch, setContainerSearch] = useState('');
  const [activeTab, setActiveTab] = useState<AssetTabKey>('host');
  const [assets, setAssets] = useState<HostAsset[]>([]);
  const [loading, setLoading] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importMode, setImportMode] = useState<ImportMode>('create');
  const [importLoading, setImportLoading] = useState(false);
  const [hostFilters, setHostFilters] = useState<HostSearchParams>({});

  const loadAssets = async () => {
    setLoading(true);
    try {
      const data = await hostAssetApi.getAll();
      setAssets(Array.isArray(data) ? data : []);
    } catch (error) {
      console.error('加载资产失败:', error);
      message.error('加载资产失败');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAssets();
  }, []);

  useEffect(() => {
    if (!loaded) return;
    if (canImportCreateHostAssets) {
      setImportMode('create');
    } else if (canImportOverwriteHostAssets) {
      setImportMode('overwrite');
    }
  }, [loaded, canImportCreateHostAssets, canImportOverwriteHostAssets]);

  const hostAssets = useMemo(
    () => assets.filter((asset) => !isContainerAsset(asset)),
    [assets],
  );
  const containerAssets = useMemo(
    () => assets.filter((asset) => isContainerAsset(asset)),
    [assets],
  );

  const filteredHostAssets = useMemo(() => {
    const match = (value: string | undefined, query: string | undefined) =>
      !query || (value || '').toLowerCase().includes(query.toLowerCase());
    return hostAssets.filter((asset) =>
      match(asset.name, hostFilters.name)
      && match(asset.mainIp, hostFilters.mainIp)
      && match(asset.env, hostFilters.env)
      && match(asset.centerName, hostFilters.centerName)
      && match(asset.teamName, hostFilters.teamName)
      && match(asset.systemName, hostFilters.systemName)
      && match(asset.subSystemName, hostFilters.subSystemName)
      && match(asset.systemNumber, hostFilters.systemNumber)
      && match(asset.developmentSupportPersonnel, hostFilters.developmentSupportPersonnel),
    );
  }, [hostAssets, hostFilters]);

  const filteredContainerAssets = useMemo(() => {
    const keyword = containerSearch.trim().toLowerCase();
    if (!keyword) return containerAssets;
    return containerAssets.filter((asset) => {
      const haystack = [
        asset.name,
        asset.mainIp,
        asset.env,
        asset.centerName,
        asset.teamName,
        asset.systemName,
        asset.subSystemName,
        asset.namespaceName,
        asset.application,
        asset.serviceName,
        asset.deployment,
        asset.containerGroup,
        asset.imageRef,
      ].join(' ').toLowerCase();
      return haystack.includes(keyword);
    });
  }, [containerAssets, containerSearch]);

  const openImport = () => {
    if (!canImportHostAssets) {
      message.error('当前账号无资产导入权限');
      return;
    }
    setImportFile(null);
    if (canImportCreateHostAssets) {
      setImportMode('create');
    } else if (canImportOverwriteHostAssets) {
      setImportMode('overwrite');
    }
    setImportOpen(true);
  };

  const handleUpload: UploadProps['beforeUpload'] = (file) => {
    const lower = file.name.toLowerCase();
    const isExcel = lower.endsWith('.xlsx') || lower.endsWith('.xls');
    if (!isExcel) {
      message.error('请上传 .xlsx / .xls 文件');
      return Upload.LIST_IGNORE;
    }
    setImportFile(file);
    return false;
  };

  const handleDownloadTemplate = async () => {
    try {
      if (activeTab === 'container') {
        await hostAssetApi.downloadContainerImportTemplate();
        message.success('容器资产模板已下载');
      } else {
        await hostAssetApi.downloadImportTemplate();
        message.success('主机资产模板已下载');
      }
    } catch (error: any) {
      message.error(error?.message || '下载模板失败');
    }
  };

  const submitImport = async () => {
    if (!importFile) {
      message.error('请先选择要导入的文件');
      return;
    }
    if (importMode === 'create' && !canImportCreateHostAssets) {
      message.error('当前账号无新增导入权限');
      return;
    }
    if (importMode === 'overwrite' && !canImportOverwriteHostAssets) {
      message.error('当前账号无覆盖导入权限');
      return;
    }
    setImportLoading(true);
    try {
      const result = await hostAssetApi.importXlsx(importFile, importMode);
      message.success(result);
      setImportOpen(false);
      setImportFile(null);
      await loadAssets();
    } catch (error: any) {
      message.error(error?.message || '导入失败');
    } finally {
      setImportLoading(false);
    }
  };

  const hostColumns = [
    { title: '名称', dataIndex: 'name', key: 'name', width: 220, ellipsis: true },
    { title: '主机 IP', dataIndex: 'mainIp', key: 'mainIp', width: 140 },
    {
      title: '环境',
      dataIndex: 'env',
      key: 'env',
      width: 100,
      render: (value: string) => (value ? <Tag color="blue">{value}</Tag> : '-'),
    },
    { title: '中心名称', dataIndex: 'centerName', key: 'centerName', width: 140, ellipsis: true },
    { title: '业务线名称', dataIndex: 'teamName', key: 'teamName', width: 180, ellipsis: true },
    { title: '系统名称', dataIndex: 'systemName', key: 'systemName', width: 160, ellipsis: true },
    { title: '子系统名称', dataIndex: 'subSystemName', key: 'subSystemName', width: 160, ellipsis: true },
    { title: '系统编号', dataIndex: 'systemNumber', key: 'systemNumber', width: 130 },
    { title: '开发支持人员', dataIndex: 'developmentSupportPersonnel', key: 'developmentSupportPersonnel', width: 160, ellipsis: true },
    {
      title: '更新时间',
      dataIndex: 'updatedAt',
      key: 'updatedAt',
      width: 180,
      render: (value: string) => (value ? new Date(value).toLocaleString() : '-'),
    },
  ];

  const containerColumns = [
    { title: '环境', dataIndex: 'env', key: 'env', width: 80, render: (v: string) => (v ? <Tag color="blue">{v}</Tag> : '-') },
    { title: '中心', dataIndex: 'centerName', key: 'centerName', width: 120, ellipsis: true },
    { title: '业务线', dataIndex: 'teamName', key: 'teamName', width: 140, ellipsis: true },
    { title: '系统', dataIndex: 'systemName', key: 'systemName', width: 160, ellipsis: true },
    { title: '子系统', dataIndex: 'subSystemName', key: 'subSystemName', width: 140, ellipsis: true },
    { title: '命名空间', dataIndex: 'namespaceName', key: 'namespaceName', width: 110, ellipsis: true },
    { title: '应用', dataIndex: 'application', key: 'application', width: 140, ellipsis: true },
    { title: '服务', dataIndex: 'serviceName', key: 'serviceName', width: 140, ellipsis: true },
    { title: '部署', dataIndex: 'deployment', key: 'deployment', width: 150, ellipsis: true },
    {
      title: '容器组',
      dataIndex: 'containerGroup',
      key: 'containerGroup',
      width: 220,
      ellipsis: true,
      render: (value: string, record: HostAsset) => value || record.name || '-',
    },
    { title: '实时 IP', dataIndex: 'mainIp', key: 'mainIp', width: 130 },
    { title: 'CPU', dataIndex: 'cpu', key: 'cpu', width: 70 },
    { title: '内存', dataIndex: 'memory', key: 'memory', width: 80 },
    { title: '镜像', dataIndex: 'imageRef', key: 'imageRef', width: 260, ellipsis: true },
    { title: '创建时间', dataIndex: 'containerCreatedAt', key: 'containerCreatedAt', width: 150 },
  ];

  const importModalTitle = activeTab === 'container' ? '导入容器资产' : '导入主机资产';

  return (
    <div style={{ padding: 24 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, marginBottom: 16 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22 }}>主机资产</h1>
          <Text type="secondary" style={{ fontSize: 13 }}>
            管理主机资产与容器资产清单，支持按「IP + 子系统」匹配导入
          </Text>
        </div>
        <Space wrap>
          <Button icon={<ReloadOutlined />} onClick={loadAssets}>刷新</Button>
          {loaded && canImportHostAssets && (
            <Button type="primary" icon={<UploadOutlined />} onClick={openImport}>
              {activeTab === 'container' ? '导入容器清单' : '导入 Excel'}
            </Button>
          )}
        </Space>
      </div>

      <Tabs
        activeKey={activeTab}
        onChange={(key) => setActiveTab(key as AssetTabKey)}
        type="card"
        items={[
          {
            key: 'host',
            label: '主机资产',
            children: (
              <Card size="small" styles={{ body: { padding: 16 } }}>
                <Form
                  form={hostForm}
                  layout="inline"
                  style={{ marginBottom: 16, rowGap: 12 }}
                  onValuesChange={() => setHostFilters(hostForm.getFieldsValue())}
                >
                  <Form.Item name="name"><Input placeholder="名称" allowClear /></Form.Item>
                  <Form.Item name="mainIp"><Input placeholder="主机 IP" allowClear /></Form.Item>
                  <Form.Item name="env"><Input placeholder="环境" allowClear /></Form.Item>
                  <Form.Item name="centerName"><Input placeholder="中心名称" allowClear /></Form.Item>
                  <Form.Item name="teamName"><Input placeholder="业务线名称" allowClear /></Form.Item>
                  <Form.Item name="systemName"><Input placeholder="系统名称" allowClear /></Form.Item>
                  <Form.Item name="subSystemName"><Input placeholder="子系统名称" allowClear /></Form.Item>
                  <Form.Item name="systemNumber"><Input placeholder="系统编号" allowClear /></Form.Item>
                  <Form.Item name="developmentSupportPersonnel"><Input placeholder="开发支持人员" allowClear /></Form.Item>
                  <Form.Item>
                    <Button type="primary" onClick={() => setHostFilters(hostForm.getFieldsValue())}>搜索</Button>
                  </Form.Item>
                  <Form.Item>
                    <Button onClick={() => { hostForm.resetFields(); setHostFilters({}); }}>重置</Button>
                  </Form.Item>
                </Form>
                <div style={{ marginBottom: 12, color: '#64748b', fontSize: 12 }}>
                  共 {filteredHostAssets.length} 条主机资产
                </div>
                <Table
                  rowKey="id"
                  loading={loading}
                  columns={hostColumns}
                  dataSource={filteredHostAssets}
                  pagination={{ pageSize: 10, showSizeChanger: true }}
                  scroll={{ x: 1400 }}
                  size="small"
                />
              </Card>
            ),
          },
          {
            key: 'container',
            label: '容器资产',
            children: (
              <Card size="small" styles={{ body: { padding: 16 } }}>
                <Input
                  allowClear
                  placeholder="搜索环境、系统、容器组、IP、镜像等"
                  value={containerSearch}
                  onChange={(e) => setContainerSearch(e.target.value)}
                  style={{ width: 360, marginBottom: 16 }}
                />
                <div style={{ marginBottom: 12, color: '#64748b', fontSize: 12 }}>
                  共 {filteredContainerAssets.length} 条容器资产
                </div>
                <Table
                  rowKey="id"
                  loading={loading}
                  columns={containerColumns}
                  dataSource={filteredContainerAssets}
                  pagination={{ pageSize: 10, showSizeChanger: true }}
                  scroll={{ x: 2200 }}
                  size="small"
                />
              </Card>
            ),
          },
        ]}
      />

      <Modal
        title={importModalTitle}
        open={importOpen}
        onOk={submitImport}
        onCancel={() => {
          setImportOpen(false);
          setImportFile(null);
        }}
        confirmLoading={importLoading}
        destroyOnClose
        width={640}
        okText="开始导入"
      >
        {activeTab === 'container' ? (
          <>
            <Paragraph type="secondary">
              模板与「预发容器清单.xlsx」一致：环境、中心、战队、系统、子系统、命名空间、应用、服务、部署、容器组、实时IP地址、CPU、内存、镜像、创建时间。
              匹配键为「实时IP地址 + 子系统」。
            </Paragraph>
            <Button icon={<DownloadOutlined />} onClick={handleDownloadTemplate} style={{ marginBottom: 16 }}>
              下载容器清单模板
            </Button>
          </>
        ) : (
          <>
            <div style={{ marginBottom: 16, color: '#64748b' }}>
              请上传主机资产 Excel 文件（.xlsx），可先下载模板填写后上传。匹配键为「主机IP + 子系统名称」。
            </div>
            <Button icon={<DownloadOutlined />} onClick={handleDownloadTemplate} style={{ marginBottom: 12 }}>
              下载导入模板
            </Button>
            <ul style={{ fontSize: 12, color: '#666', marginLeft: 20, marginBottom: 16 }}>
              <li>主机名称（必填）</li>
              <li>主机IP（选填；有值时与子系统名称共同匹配）</li>
              <li>环境、中心名称、战队名称（选填）</li>
              <li>系统名称、子系统名称、系统编号、开发支持人员（选填）</li>
            </ul>
          </>
        )}
        <div style={{ marginBottom: 16 }}>
          <Text strong>导入方式</Text>
          <Radio.Group
            value={importMode}
            onChange={(e) => setImportMode(e.target.value)}
            style={{ display: 'block', marginTop: 8 }}
          >
            <Space direction="vertical">
              {canImportCreateHostAssets && (
                <Radio value="create">
                  {activeTab === 'container' ? '新增导入：IP+子系统已存在时跳过' : '新增导入：主机IP+子系统已存在时跳过，仅导入新记录'}
                </Radio>
              )}
              {canImportOverwriteHostAssets && (
                <Radio value="overwrite">
                  {activeTab === 'container' ? '覆盖导入：IP+子系统已存在时覆盖更新' : '覆盖导入：主机IP+子系统已存在时覆盖更新，不存在时新增'}
                </Radio>
              )}
            </Space>
          </Radio.Group>
        </div>
        <Upload
          beforeUpload={handleUpload}
          showUploadList={false}
          accept=".xlsx,.xls,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,application/vnd.ms-excel"
        >
          <Button icon={<DatabaseOutlined />}>选择 Excel 文件</Button>
        </Upload>
        {importFile && (
          <div style={{ marginTop: 12 }}>已选择文件：{importFile.name}</div>
        )}
      </Modal>
    </div>
  );
};

export default HostAssetManagement;
