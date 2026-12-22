import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Divider,
  Form,
  Input,
  InputNumber,
  Progress,
  Row,
  Select,
  Space,
  Statistic,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  Upload,
  message,
} from 'antd';
import type { ColumnsType } from 'antd/es/table';
import type { UploadFile } from 'antd/es/upload/interface';
import { CloudSyncOutlined, DatabaseOutlined, DownloadOutlined, FolderOpenOutlined, HistoryOutlined, LinkOutlined, ReloadOutlined, SaveOutlined, UploadOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { get, postForm, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import { ecoFilesProcessed, stageLabel, useVulnIntelSync, vulnIntelProgressProps, type VulnIntelSyncRun } from '../../contexts/VulnIntelSyncContext';
import { VULN_INTEL_ECOSYSTEMS } from '../../constants/vulnIntelEcosystems';
import {
  type DetectedImportPackage,
  type FolderScanResult,
  formatFileSize,
  scanOsvImportFolder,
} from '../../utils/vulnIntelImportMatcher';
import {
  OPERATION_LABELS,
  STATUS_TAG,
  SYNC_BUTTON_LABEL,
  TRIGGER_LABELS,
  buildFreshnessAlert,
  formatDuration,
  formatSyncTime,
  type SyncHistoryPage,
  type VulnIntelDownloadUrl,
  type VulnIntelSyncSettings,
  type VulnIntelSyncSettingsForm,
} from './vulnIntelShared';

const { Text, Paragraph, Title } = Typography;

/**
 * 「漏洞情报库」页：本地 OSV 漏洞库的条目、在线同步、离线导入与同步记录。
 * 原先挤在「SCA 设置」页底部一个默认收起的折叠区里（1436 行的文件装两摊事），
 * 但它的受众（需要同步权限）、操作节奏（定期同步 / 导入）都与 SCA 扫描行为不同，故独立成页。
 * SCA 扫描行为仍在「SCA 设置」维护。
 */
const VulnIntelLibrarySettingsPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [historyLoading, setHistoryLoading] = useState(false);
  const [syncHistory, setSyncHistory] = useState<SyncHistoryPage | null>(null);
  const [historyPage, setHistoryPage] = useState(1);
  const [historyPageSize, setHistoryPageSize] = useState(10);
  const [syncSettingsForm] = Form.useForm<VulnIntelSyncSettingsForm>();
  const [syncSettingsLoading, setSyncSettingsLoading] = useState(false);
  const [syncSettingsSaving, setSyncSettingsSaving] = useState(false);
  const [importEco, setImportEco] = useState('Maven');
  const [importReplace, setImportReplace] = useState(true);
  const [importMode, setImportMode] = useState<'single' | 'folder'>('folder');
  const [importFileList, setImportFileList] = useState<UploadFile[]>([]);
  const [folderScan, setFolderScan] = useState<FolderScanResult | null>(null);
  const [importing, setImporting] = useState(false);
  const folderInputRef = useRef<HTMLInputElement>(null);
  const [downloadUrls, setDownloadUrls] = useState<VulnIntelDownloadUrl[]>([]);
  const [proxyPasswordConfigured, setProxyPasswordConfigured] = useState(false);
  const {
    status: intelStatus,
    syncing,
    loading: syncStarting,
    canSync,
    startSync,
    refreshStatus,
  } = useVulnIntelSync();

  const loadSyncSettings = useCallback(async () => {
    if (!canSync) return;
    setSyncSettingsLoading(true);
    try {
      const data = await get<VulnIntelSyncSettings>('/api/vuln-intel/sync-settings');
      syncSettingsForm.setFieldsValue({
        ignoreSystemProxy: data.ignoreSystemProxy,
        proxyEnabled: data.proxyEnabled,
        proxyHost: data.proxyHost ?? '',
        proxyPort: data.proxyPort ?? 7891,
        proxyUsername: data.proxyUsername ?? '',
        proxyPassword: '',
      });
      setDownloadUrls(data.downloadUrls ?? []);
      setProxyPasswordConfigured(data.proxyPasswordConfigured);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载同步设置失败');
    } finally {
      setSyncSettingsLoading(false);
    }
  }, [canSync, syncSettingsForm]);

  const handleSaveSyncSettings = async () => {
    try {
      const values = await syncSettingsForm.validateFields();
      setSyncSettingsSaving(true);
      await put<VulnIntelSyncSettings>('/api/vuln-intel/sync-settings', {
        ignoreSystemProxy: values.ignoreSystemProxy,
        proxyEnabled: values.proxyEnabled,
        proxyHost: values.proxyHost,
        proxyPort: values.proxyPort,
        proxyUsername: values.proxyUsername,
        proxyPassword: values.proxyPassword || undefined,
      });
      message.success('同步网络设置已保存，下次同步立即生效');
      await loadSyncSettings();
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      message.error(err instanceof Error ? err.message : '保存失败');
    } finally {
      setSyncSettingsSaving(false);
    }
  };

  const handleImportZip = async () => {
    if (importFileList.length === 0 || !importFileList[0].originFileObj) {
      message.warning('请先选择 OSV all.zip 文件');
      return;
    }
    if (taskBusy) {
      message.warning('已有漏洞库任务在运行，请等待完成');
      return;
    }
    setImporting(true);
    try {
      const formData = new FormData();
      formData.append('file', importFileList[0].originFileObj);
      formData.append('ecosystem', importEco);
      formData.append('replaceExisting', String(importReplace));
      const res = await postForm<{ message?: string }>('/api/vuln-intel/import', formData);
      message.info(res?.message ?? '离线包导入已启动');
      setImportFileList([]);
      await refreshStatus();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '导入启动失败');
    } finally {
      setImporting(false);
    }
  };

  const handleFolderSelect = (event: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(event.target.files ?? []);
    setFolderScan(scanOsvImportFolder(files));
    event.target.value = '';
  };

  const handleBatchImport = async () => {
    if (!folderScan || folderScan.matched.length === 0) {
      message.warning('未识别到可导入的 OSV 更新包');
      return;
    }
    if (taskBusy) {
      message.warning('已有漏洞库任务在运行，请等待完成');
      return;
    }
    setImporting(true);
    try {
      const formData = new FormData();
      folderScan.matched.forEach((pkg) => {
        formData.append('files', pkg.file, pkg.file.name);
        formData.append('ecosystems', pkg.ecosystem);
      });
      formData.append('replaceExisting', String(importReplace));
      const res = await postForm<{ message?: string }>('/api/vuln-intel/import-batch', formData);
      message.info(res?.message ?? `批量导入已启动（${folderScan.matched.length} 个生态）`);
      setFolderScan(null);
      await refreshStatus();
    } catch (err) {
      message.error(err instanceof Error ? err.message : '批量导入启动失败');
    } finally {
      setImporting(false);
    }
  };

  const loadSyncHistory = useCallback(async (page = historyPage, size = historyPageSize) => {
    if (!canSync) return;
    setHistoryLoading(true);
    try {
      const data = await get<SyncHistoryPage>(
        `/api/vuln-intel/sync/history?page=${Math.max(page - 1, 0)}&size=${size}`
      );
      setSyncHistory(data);
    } catch {
      /* ignore */
    } finally {
      setHistoryLoading(false);
    }
  }, [canSync, historyPage, historyPageSize]);

  useEffect(() => {
    void loadSyncHistory();
  }, [loadSyncHistory, syncing]);

  useEffect(() => {
    void refreshStatus();
    void loadSyncSettings();
  }, [refreshStatus, loadSyncSettings]);

  const historyColumns: ColumnsType<VulnIntelSyncRun> = [
    {
      title: '开始时间',
      dataIndex: 'startedAt',
      width: 160,
      render: (v: string) => formatSyncTime(v) ?? '—',
    },
    {
      title: '类型',
      dataIndex: 'operation',
      width: 100,
      render: (v: string) => OPERATION_LABELS[v] ?? v ?? '—',
    },
    {
      title: '生态',
      dataIndex: 'ecosystem',
      width: 90,
      render: (v: string) => v || '—',
    },
    {
      title: '触发',
      dataIndex: 'triggerSource',
      width: 80,
      render: (v: string) => TRIGGER_LABELS[v] ?? v ?? '—',
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 90,
      render: (v: string, record) => {
        const tag = STATUS_TAG[v] ?? { color: 'default', text: v };
        return (
          <Space size={4}>
            <Tag color={tag.color}>{tag.text}</Tag>
            {record.forceFullDownload && <Tag color="volcano">强制</Tag>}
          </Space>
        );
      },
    },
    {
      title: '处理 / 写入',
      width: 130,
      render: (_: unknown, record) =>
        `${(record.filesProcessed ?? 0).toLocaleString()} / ${(record.entriesUpserted ?? 0).toLocaleString()}`,
    },
    {
      title: '耗时',
      dataIndex: 'durationSeconds',
      width: 100,
      render: (v: number) => formatDuration(v),
    },
    {
      title: '结束时间',
      dataIndex: 'finishedAt',
      width: 160,
      render: (v: string) => formatSyncTime(v) ?? (v ? v : '—'),
    },
    {
      title: '详情',
      dataIndex: 'errorMessage',
      ellipsis: true,
      render: (v: string | null, record) => {
        if (record.status === 'running') {
          return record.syncStage ? stageLabel(record) : '执行中…';
        }
        if (v) return <Tooltip title={v}><span>{v}</span></Tooltip>;
        return record.status === 'success' ? '完成' : '—';
      },
    },
  ];

  const intelEmpty = (intelStatus?.totalEntries ?? 0) === 0;
  const taskBusy = syncing || syncStarting || importing;
  const activeRun = intelStatus?.activeRun;
  const progressPercent = intelStatus?.progressPercent ?? activeRun?.progressPercent ?? 0;
  const freshnessAlert = intelStatus ? buildFreshnessAlert(intelStatus, canSync) : null;
  const lastSuccessLabel = formatSyncTime(intelStatus?.lastSuccessSyncAt);
  const proxyEnabledWatch = Form.useWatch('proxyEnabled', syncSettingsForm);

  const importDownloadColumns: ColumnsType<VulnIntelDownloadUrl> = [
    {
      title: '生态',
      dataIndex: 'label',
      width: 180,
    },
    {
      title: 'OSV all.zip 下载地址',
      dataIndex: 'downloadUrl',
      render: (url: string) => (
        <Space orientation="vertical" size={0}>
          <Typography.Link href={url} target="_blank" rel="noopener noreferrer">
            <LinkOutlined /> 浏览器下载
          </Typography.Link>
          <Text copyable={{ text: url }} type="secondary" style={{ fontSize: 12, wordBreak: 'break-all' }}>
            {url}
          </Text>
        </Space>
      ),
    },
  ];

  const detectedImportColumns: ColumnsType<DetectedImportPackage> = [
    { title: '生态', dataIndex: 'label', width: 120 },
    { title: '相对路径', dataIndex: 'relativePath', ellipsis: true },
    { title: '识别依据', dataIndex: 'matchReason', width: 180, ellipsis: true },
    {
      title: '大小',
      dataIndex: 'size',
      width: 100,
      render: (size: number) => formatFileSize(size),
    },
  ];

  return (
    <Space orientation="vertical" size={16} style={{ width: '100%' }}>
      <Card
        loading={syncStarting && !intelStatus}
        style={{
          borderRadius: tokens.radius.lg,
          border: `1px solid ${tokens.color.border.subtle}`,
        }}
        title={
          <Text strong>
            <DatabaseOutlined style={{ marginRight: 8 }} />
            本地漏洞库 · 数据库条目
          </Text>
        }
        extra={
          intelStatus?.scheduledSyncEnabled ? (
            <Space size={4}>
              <Tag color="blue">每周日凌晨自动同步</Tag>
              <Tag color="default">未变化时跳过下载</Tag>
            </Space>
          ) : (
            <Tag color="default">未变化时跳过下载</Tag>
          )
        }
      >
        {intelEmpty && !intelStatus?.syncing && !freshnessAlert && (
          <HoverExpandAlert
            type="info"
            style={{ marginBottom: 16 }}
            message="本地漏洞库为空"
            description={
              canSync
                ? `请点击「${SYNC_BUTTON_LABEL}」拉取 Maven、npm、PyPI、Packagist、Go、Rust、Ruby、.NET、Pub、CocoaPods 等 OSV 漏洞数据。`
                : 'SCA 将依赖在线 OSV 回退（若已开启）；请联系管理员同步漏洞库。'
            }
          />
        )}
        <Row gutter={[16, 16]} align="middle">
          <Col xs={12} sm={8} md={6} lg={4}>
            <Tooltip title="vuln_intel_entries 表中的漏洞记录总数（按包坐标展开，一条 advisory 可能对应多条）">
              <Statistic title="本地数据库条目" value={intelStatus?.totalEntries ?? 0} />
            </Tooltip>
          </Col>
          {VULN_INTEL_ECOSYSTEMS.map((eco) => (
            <Col xs={12} sm={8} md={6} lg={4} key={eco.key}>
              <Statistic
                title={`${eco.label} 条目`}
                value={intelStatus?.entriesByEcosystem?.[eco.key] ?? 0}
              />
            </Col>
          ))}
          <Col xs={12} sm={8} md={6} lg={4}>
            <Tooltip title="NVD 补充的 CVE 摘要与 CVSS 等元数据">
              <Statistic title="CVE 元数据" value={intelStatus?.cveMetadataCount ?? 0} />
            </Tooltip>
          </Col>
          <Col xs={24} lg={8}>
            {canSync && (
              <Space wrap>
                <Button
                  type="primary"
                  icon={<CloudSyncOutlined />}
                  loading={taskBusy}
                  disabled={taskBusy}
                  onClick={() => void startSync(false)}
                >
                  {SYNC_BUTTON_LABEL}
                </Button>
                <Button
                  icon={<CloudSyncOutlined />}
                  loading={taskBusy}
                  disabled={taskBusy}
                  onClick={() => void startSync(true)}
                >
                  强制全量同步
                </Button>
              </Space>
            )}
          </Col>
        </Row>

        {intelStatus?.syncing && activeRun && (
          <div style={{ marginTop: 16 }}>
            <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>
              {stageLabel(activeRun)}
            </Text>
            <Progress
              {...vulnIntelProgressProps(activeRun, progressPercent)}
              status="active"
            />
            <Text type="secondary" style={{ fontSize: 12, marginTop: 8, display: 'block' }}>
              已处理 {ecoFilesProcessed(activeRun).toLocaleString()} 个 advisory，写入{' '}
              {activeRun.entriesUpserted?.toLocaleString() ?? 0} 条记录 · 后台运行，可离开本页
            </Text>
          </div>
        )}
        {freshnessAlert && (
          <Alert
            style={{ marginTop: 16 }}
            type={freshnessAlert.type}
            showIcon
            message={freshnessAlert.message}
            description={freshnessAlert.description}
          />
        )}
        {!freshnessAlert && lastSuccessLabel && !intelStatus?.syncing && (
          <Text type="secondary" style={{ display: 'block', marginTop: 16, fontSize: 13 }}>
            上次成功更新：{lastSuccessLabel}
            {intelStatus?.daysSinceLastSuccessSync != null && intelStatus.daysSinceLastSuccessSync > 0
              ? `（${intelStatus.daysSinceLastSuccessSync} 天前）`
              : '（今天）'}
          </Text>
        )}
      </Card>

      {canSync && (
        <Card
          loading={syncSettingsLoading}
          style={{
            borderRadius: tokens.radius.lg,
            border: `1px solid ${tokens.color.border.subtle}`,
          }}
          title={
            <Text strong>
              <CloudSyncOutlined style={{ marginRight: 8 }} />
              漏洞库同步 · 网络与离线导入
            </Text>
          }
        >
          <HoverExpandAlert
            type="info"
            style={{ marginBottom: 16 }}
            message="网络说明"
            description="在线同步从 Google OSV 公开桶拉取各生态 all.zip。若出现 SSL 握手失败，请开启「忽略系统代理」；若需走 Clash 等工具，请开启自定义代理并填写地址。"
          />

          <Title level={5} style={{ marginTop: 0 }}>出站网络代理</Title>
          <Form
            form={syncSettingsForm}
            layout="vertical"
            initialValues={{
              ignoreSystemProxy: true,
              proxyEnabled: false,
              proxyHost: '127.0.0.1',
              proxyPort: 7891,
              proxyUsername: '',
              proxyPassword: '',
            }}
          >
            <Row gutter={[24, 0]}>
              <Col xs={24} md={12}>
                <Form.Item
                  name="ignoreSystemProxy"
                  label="忽略系统代理"
                  valuePropName="checked"
                  extra="推荐开启：避免 macOS 系统代理（如 Clash 7891）导致 Java SSL 握手失败"
                >
                  <Switch />
                </Form.Item>
              </Col>
              <Col xs={24} md={12}>
                <Form.Item
                  name="proxyEnabled"
                  label="使用自定义 HTTP 代理"
                  valuePropName="checked"
                  extra="需要代理访问 Google 时开启，并填写下方主机与端口"
                >
                  <Switch />
                </Form.Item>
              </Col>
              {proxyEnabledWatch && (
                <>
                  <Col xs={24} md={8}>
                    <Form.Item
                      name="proxyHost"
                      label="代理主机"
                      rules={[{ required: true, message: '请输入代理主机' }]}
                    >
                      <Input placeholder="127.0.0.1" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} md={8}>
                    <Form.Item
                      name="proxyPort"
                      label="代理端口"
                      rules={[{ required: true, type: 'number', min: 1, max: 65535 }]}
                    >
                      <InputNumber min={1} max={65535} style={{ width: '100%' }} placeholder="7891" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} md={8}>
                    <Form.Item name="proxyUsername" label="代理用户名（可选）">
                      <Input placeholder="留空表示无需认证" />
                    </Form.Item>
                  </Col>
                  <Col xs={24} md={12}>
                    <Form.Item
                      name="proxyPassword"
                      label="代理密码（可选）"
                      extra={proxyPasswordConfigured ? '已保存密码；留空则不修改' : '首次填写后将加密保存在平台设置中'}
                    >
                      <Input.Password placeholder={proxyPasswordConfigured ? '留空保持原密码' : '可选'} />
                    </Form.Item>
                  </Col>
                </>
              )}
            </Row>
            <Button
              type="primary"
              icon={<SaveOutlined />}
              loading={syncSettingsSaving}
              onClick={() => void handleSaveSyncSettings()}
            >
              保存网络设置
            </Button>
          </Form>

          <Divider />

          <Title level={5}>
            <DownloadOutlined style={{ marginRight: 8 }} />
            离线包下载地址
          </Title>
          <Paragraph type="secondary">
            无法在线同步时，可先下载对应生态的 OSV all.zip，再在本页上传导入。文件格式须为官方 OSV 批量导出 zip。
          </Paragraph>
          <Table<VulnIntelDownloadUrl>
            rowKey="ecosystem"
            size="small"
            pagination={false}
            columns={importDownloadColumns}
            dataSource={downloadUrls}
            scroll={{ x: 720 }}
            style={{ marginBottom: 24 }}
          />

          <Title level={5}>
            <UploadOutlined style={{ marginRight: 8 }} />
            手动上传导入
          </Title>
          <Paragraph type="secondary">
            推荐将各生态 all.zip 放在以生态名命名的子目录中（如 <Text code>Maven/all.zip</Text>、<Text code>npm/all.zip</Text>），
            选择文件夹后将自动识别；也支持 <Text code>Maven.zip</Text> 等命名方式。
          </Paragraph>

          <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
            <Col xs={24} md={8}>
              <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>上传方式</Text>
              <Select
                style={{ width: '100%' }}
                value={importMode}
                onChange={(v: 'single' | 'folder') => {
                  setImportMode(v);
                  setImportFileList([]);
                  setFolderScan(null);
                }}
                options={[
                  { value: 'folder', label: '选择文件夹（自动识别）' },
                  { value: 'single', label: '选择单个 zip 文件' },
                ]}
              />
            </Col>
            <Col xs={24} md={8}>
              <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>导入模式</Text>
              <Select
                style={{ width: '100%' }}
                value={importReplace ? 'replace' : 'merge'}
                onChange={(v) => setImportReplace(v === 'replace')}
                options={[
                  { value: 'replace', label: '替换对应生态已有数据' },
                  { value: 'merge', label: '合并追加（不删除旧数据）' },
                ]}
              />
            </Col>
          </Row>

          {importMode === 'folder' ? (
            <>
              <Space wrap style={{ marginBottom: 16 }}>
                <input
                  ref={folderInputRef}
                  type="file"
                  multiple
                  style={{ display: 'none' }}
                  {...({ webkitdirectory: '', directory: '' } as React.InputHTMLAttributes<HTMLInputElement>)}
                  onChange={handleFolderSelect}
                />
                <Button icon={<FolderOpenOutlined />} onClick={() => folderInputRef.current?.click()}>
                  选择文件夹
                </Button>
                {folderScan && (
                  <Button onClick={() => setFolderScan(null)}>清除选择</Button>
                )}
              </Space>

              {folderScan && folderScan.matched.length > 0 && (
                <>
                  <HoverExpandAlert
                    type="success"
                    style={{ marginBottom: 12 }}
                    message={`已识别 ${folderScan.matched.length} 个生态更新包`}
                    description="确认无误后点击「批量导入」开始后台任务。"
                  />
                  <Table<DetectedImportPackage>
                    rowKey="ecosystem"
                    size="small"
                    pagination={false}
                    columns={detectedImportColumns}
                    dataSource={folderScan.matched}
                    scroll={{ x: 640 }}
                    style={{ marginBottom: 16 }}
                  />
                </>
              )}

              {folderScan && folderScan.unmatched.length > 0 && (
                <HoverExpandAlert
                  type="warning"
                  style={{ marginBottom: 16 }}
                  message={`${folderScan.unmatched.length} 个 zip 未能识别生态`}
                  description={
                    <ul style={{ margin: '8px 0 0', paddingLeft: 20 }}>
                      {folderScan.unmatched.slice(0, 8).map((item) => (
                        <li key={item.relativePath}>
                          <Text code>{item.relativePath}</Text>（{formatFileSize(item.size)}）
                        </li>
                      ))}
                      {folderScan.unmatched.length > 8 && (
                        <li>…另有 {folderScan.unmatched.length - 8} 个文件</li>
                      )}
                    </ul>
                  }
                />
              )}

              {folderScan && folderScan.matched.length === 0 && (
                <HoverExpandAlert
                  type="info"
                  style={{ marginBottom: 16 }}
                  message="未识别到 OSV 更新包"
                  description="请确认文件夹内包含 Maven/all.zip、npm/all.zip 等标准结构，或使用单文件上传。"
                />
              )}

              <Button
                type="primary"
                icon={<UploadOutlined />}
                loading={importing}
                disabled={taskBusy || !folderScan || folderScan.matched.length === 0}
                onClick={() => void handleBatchImport()}
              >
                批量导入（{folderScan?.matched.length ?? 0} 个生态）
              </Button>
            </>
          ) : (
            <>
              <Row gutter={[16, 16]} align="middle">
                <Col xs={24} md={8}>
                  <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>目标生态</Text>
                  <Select
                    style={{ width: '100%' }}
                    value={importEco}
                    onChange={setImportEco}
                    options={VULN_INTEL_ECOSYSTEMS.map((eco) => ({
                      value: eco.key,
                      label: eco.label,
                    }))}
                  />
                </Col>
                <Col xs={24} md={8}>
                  <Text type="secondary" style={{ display: 'block', marginBottom: 8 }}>OSV all.zip 文件</Text>
                  <Upload
                    accept=".zip"
                    maxCount={1}
                    fileList={importFileList}
                    beforeUpload={() => false}
                    onChange={({ fileList }) => setImportFileList(fileList.slice(-1))}
                  >
                    <Button icon={<UploadOutlined />}>选择 zip 文件</Button>
                  </Upload>
                </Col>
              </Row>
              <Button
                type="primary"
                icon={<UploadOutlined />}
                style={{ marginTop: 16 }}
                loading={importing}
                disabled={taskBusy || importFileList.length === 0}
                onClick={() => void handleImportZip()}
              >
                开始导入
              </Button>
            </>
          )}
        </Card>
      )}

      {canSync && (
        <Card
          loading={historyLoading && !syncHistory}
          style={{
            borderRadius: tokens.radius.lg,
            border: `1px solid ${tokens.color.border.subtle}`,
          }}
          title={
            <Text strong>
              <HistoryOutlined style={{ marginRight: 8 }} />
              漏洞库同步记录
            </Text>
          }
          extra={
            <Button
              icon={<ReloadOutlined />}
              size="small"
              loading={historyLoading}
              onClick={() => void loadSyncHistory(historyPage, historyPageSize)}
            >
              刷新
            </Button>
          }
        >
          <Table<VulnIntelSyncRun>
            rowKey="id"
            size="small"
            columns={historyColumns}
            dataSource={syncHistory?.content ?? []}
            loading={historyLoading}
            scroll={{ x: 960 }}
            pagination={{
              current: historyPage,
              pageSize: historyPageSize,
              total: syncHistory?.totalElements ?? 0,
              showSizeChanger: true,
              showTotal: (total) => `共 ${total} 条记录`,
              onChange: (page, size) => {
                setHistoryPage(page);
                setHistoryPageSize(size);
                void loadSyncHistory(page, size);
              },
            }}
          />
        </Card>
      )}
    </Space>
  );
};

export default VulnIntelLibrarySettingsPanel;
