import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Collapse,
  Divider,
  Form,
  Input,
  InputNumber,
  Popconfirm,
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
import { ApartmentOutlined, CloudSyncOutlined, DatabaseOutlined, DownloadOutlined, FolderOpenOutlined, HistoryOutlined, LinkOutlined, ReloadOutlined, SaveOutlined, UploadOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { get, post, postForm, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import { ecoFilesProcessed, stageLabel, useVulnIntelSync, vulnIntelProgressProps, type VulnIntelStatus, type VulnIntelSyncRun } from '../../contexts/VulnIntelSyncContext';
import { VULN_INTEL_ECOSYSTEMS } from '../../constants/vulnIntelEcosystems';
import {
  type DetectedImportPackage,
  type FolderScanResult,
  formatFileSize,
  scanOsvImportFolder,
} from '../../utils/vulnIntelImportMatcher';

const { Text, Paragraph, Title } = Typography;

const SYNC_BUTTON_LABEL = '检查并同步';

interface SyncHistoryPage {
  content: VulnIntelSyncRun[];
  totalElements: number;
  totalPages: number;
  currentPage: number;
  size: number;
}

interface VulnIntelDownloadUrl {
  ecosystem: string;
  label: string;
  downloadUrl: string;
}

interface VulnIntelSyncSettings {
  ignoreSystemProxy: boolean;
  proxyEnabled: boolean;
  proxyHost: string;
  proxyPort: number;
  proxyUsername: string;
  proxyPasswordConfigured: boolean;
  osvBucketBase: string;
  downloadUrls: VulnIntelDownloadUrl[];
}

interface VulnIntelSyncSettingsForm {
  ignoreSystemProxy: boolean;
  proxyEnabled: boolean;
  proxyHost: string;
  proxyPort: number;
  proxyUsername: string;
  proxyPassword: string;
}

const OPERATION_LABELS: Record<string, string> = {
  sync: '在线同步',
  import: '离线导入',
  import_batch: '批量离线导入',
  nvd_enrich: 'NVD 补强',
};

const STATUS_TAG: Record<string, { color: string; text: string }> = {
  running: { color: 'processing', text: '进行中' },
  success: { color: 'success', text: '成功' },
  failed: { color: 'error', text: '失败' },
};

const TRIGGER_LABELS: Record<string, string> = {
  manual: '手动',
  scheduled: '定时',
};

const formatDuration = (seconds?: number | null) => {
  if (seconds == null || seconds <= 0) return '—';
  if (seconds < 60) return `${seconds} 秒`;
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  if (mins < 60) return secs > 0 ? `${mins} 分 ${secs} 秒` : `${mins} 分`;
  const hours = Math.floor(mins / 60);
  const remainMins = mins % 60;
  return remainMins > 0 ? `${hours} 小时 ${remainMins} 分` : `${hours} 小时`;
};

const formatSyncTime = (iso?: string) => {
  if (!iso) return null;
  return iso.replace('T', ' ').slice(0, 16);
};

const buildFreshnessAlert = (
  intelStatus: VulnIntelStatus,
  canSync: boolean
): { type: 'error' | 'warning'; message: string; description: string } | null => {
  if (!intelStatus || intelStatus.syncing) return null;

  const days = intelStatus.daysSinceLastSuccessSync;
  const threshold = intelStatus.staleThresholdDays ?? 7;
  const lastAt = formatSyncTime(intelStatus.lastSuccessSyncAt);
  const retryHint = canSync ? `请点击「${SYNC_BUTTON_LABEL}」立即重试。` : '请联系管理员执行同步。';

  if (intelStatus.lastSyncFailed) {
    const err = intelStatus.lastRun?.errorMessage;
    const stalePart =
      days != null
        ? `距上次成功更新已 ${days} 天（超过 ${threshold} 天将视为过期）。`
        : '本地漏洞库尚未有过成功更新记录。';
    return {
      type: 'error',
      message: '漏洞库更新失败',
      description: [err, stalePart, retryHint].filter(Boolean).join(' '),
    };
  }

  if (intelStatus.stale) {
    if (days == null) {
      return {
        type: 'warning',
        message: '漏洞库从未成功更新',
        description: `建议尽快完成首次同步。${retryHint}`,
      };
    }
    return {
      type: 'warning',
      message: `漏洞库已 ${days} 天未更新`,
      description: `已超过 ${threshold} 天的更新周期${
        lastAt ? `（上次成功：${lastAt}）` : ''
      }。${retryHint}`,
    };
  }

  return null;
};

interface ScaSettings {
  scanEnabled: boolean;
  failSoft: boolean;
  maxPackages: number;
  jarUnpackMaxDepth: number;
  includeTestScope: boolean;
  requireResolvedVersion: boolean;
  reachabilityEnabled: boolean;
  syncToAiQueue: boolean;
  vulnIntelEnabled: boolean;
  localFirst: boolean;
  onlineFallback: boolean;
  syftEnabled: boolean;
  syftBinary: string;
  syftTimeoutSeconds: number;
  nexusEnabled: boolean;
  nexusVersion: string;
  nexusBaseUrl: string;
  nexusRepository: string;
  nexusUsername: string;
  nexusPasswordConfigured?: boolean;
  nexusPassword?: string;
  nexusTimeoutSeconds: number;
  nexusNpmRepository?: string;
  nexusGoRepository?: string;
  nexusComposerRepository?: string;
  intelStatus?: VulnIntelStatus | null;
}

interface NexusConnectionTestResult {
  ok: boolean;
  detectedVersion?: string;
  message?: string;
}

/** 与后端 ScaSettingsDefaults 保持一致 */
const SCA_RECOMMENDED_DEFAULTS: Omit<ScaSettings, 'intelStatus' | 'nexusPasswordConfigured'> = {
  scanEnabled: true,
  failSoft: true,
  maxPackages: 2000,
  jarUnpackMaxDepth: 3,
  includeTestScope: false,
  requireResolvedVersion: true,
  reachabilityEnabled: true,
  syncToAiQueue: false,
  vulnIntelEnabled: true,
  localFirst: true,
  onlineFallback: false,
  syftEnabled: false,
  syftBinary: 'syft',
  syftTimeoutSeconds: 180,
  nexusEnabled: false,
  nexusVersion: 'AUTO',
  nexusBaseUrl: '',
  nexusRepository: 'maven-public',
  nexusUsername: '',
  nexusPassword: '',
  nexusTimeoutSeconds: 15,
  nexusNpmRepository: '',
  nexusGoRepository: '',
  nexusComposerRepository: '',
};

const ScaSettingsPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [form] = Form.useForm<ScaSettings>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [settingsIntelStatus, setSettingsIntelStatus] = useState<VulnIntelStatus | null>(null);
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
  const [nexusPasswordConfigured, setNexusPasswordConfigured] = useState(false);
  const [testingNexus, setTestingNexus] = useState(false);
  const {
    status: liveIntelStatus,
    syncing,
    loading: syncStarting,
    canSync,
    startSync,
    refreshStatus,
  } = useVulnIntelSync();

  const intelStatus = liveIntelStatus ?? settingsIntelStatus;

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

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const data = await get<ScaSettings>('/api/system/sca/settings');
      form.setFieldsValue({
        ...data,
        nexusPassword: '',
      });
      setNexusPasswordConfigured(Boolean(data.nexusPasswordConfigured));
      setSettingsIntelStatus(data.intelStatus ?? null);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载 SCA 设置失败');
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    void loadSettings();
    void refreshStatus();
    void loadSyncSettings();
  }, [loadSettings, refreshStatus, loadSyncSettings]);

  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      setSaving(true);
      const data = await put<ScaSettings>('/api/system/sca/settings', {
        ...values,
        nexusPassword: values.nexusPassword || undefined,
      });
      form.setFieldsValue({
        ...data,
        nexusPassword: '',
      });
      setNexusPasswordConfigured(Boolean(data.nexusPasswordConfigured));
      setSettingsIntelStatus(data.intelStatus ?? null);
      message.success('SCA 设置已保存，对新发起的扫描任务立即生效');
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      message.error(err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleResetDefaults = async () => {
    setResetting(true);
    try {
      const data = await post<ScaSettings>('/api/system/sca/settings/reset', {});
      form.setFieldsValue({
        ...data,
        nexusPassword: '',
      });
      setNexusPasswordConfigured(Boolean(data.nexusPasswordConfigured));
      setSettingsIntelStatus(data.intelStatus ?? null);
      message.success('已恢复为推荐默认配置');
    } catch (err) {
      message.error(err instanceof Error ? err.message : '恢复默认失败');
    } finally {
      setResetting(false);
    }
  };

  const handleTestNexus = async () => {
    try {
      const values = await form.validateFields([
        'nexusVersion',
        'nexusBaseUrl',
        'nexusRepository',
        'nexusUsername',
        'nexusPassword',
        'nexusTimeoutSeconds',
      ]);
      setTestingNexus(true);
      const result = await post<NexusConnectionTestResult>('/api/system/sca/nexus/test', {
        nexusVersion: values.nexusVersion,
        nexusBaseUrl: values.nexusBaseUrl,
        nexusRepository: values.nexusRepository,
        nexusUsername: values.nexusUsername,
        nexusPassword: values.nexusPassword || undefined,
        nexusTimeoutSeconds: values.nexusTimeoutSeconds,
      });
      if (result.ok) {
        message.success(result.message || `连接成功${result.detectedVersion ? `（${result.detectedVersion}）` : ''}`);
        if (result.detectedVersion && values.nexusVersion === 'AUTO') {
          form.setFieldValue('nexusVersion', result.detectedVersion);
        }
      } else {
        message.error(result.message || '连接失败');
      }
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      message.error(err instanceof Error ? err.message : '测试连接失败');
    } finally {
      setTestingNexus(false);
    }
  };

  const intelStale = intelStatus?.stale === true;
  const intelEmpty = (intelStatus?.totalEntries ?? 0) === 0;
  const taskBusy = syncing || syncStarting || importing;
  const activeRun = intelStatus?.activeRun;
  const progressPercent = intelStatus?.progressPercent ?? activeRun?.progressPercent ?? 0;
  const freshnessAlert = intelStatus ? buildFreshnessAlert(intelStatus, canSync) : null;
  const lastSuccessLabel = formatSyncTime(intelStatus?.lastSuccessSyncAt);
  const proxyEnabledWatch = Form.useWatch('proxyEnabled', syncSettingsForm);
  const nexusEnabledWatch = Form.useWatch('nexusEnabled', form);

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
        <Space direction="vertical" size={0}>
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
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Card
        loading={loading}
        style={{
          borderRadius: tokens.radius.lg,
          border: `1px solid ${tokens.color.border.subtle}`,
        }}
        title={
          <Text strong>
            <ApartmentOutlined style={{ marginRight: 8 }} />
            SCA 组件漏洞扫描
          </Text>
        }
      >
        <Paragraph type="secondary">
          配置项目扫描流水线中的软件成分分析（SCA）行为。保存后无需重启服务，下一次扫描任务将使用新配置。
          支持 Java / Node / Python / PHP / Go / Rust / Ruby / .NET 等多生态 SCA；
          SAST 调用图 JAR 解包层数请见同页「SAST 设置」。
        </Paragraph>

        <HoverExpandAlert
          type="info"
          style={{ marginBottom: 16 }}
          message="推荐默认策略"
          description={
            <>
              默认开启 SCA 与可达性分析；最大组件数 500；本地库优先（手工查询可开在线回退）；跳过 test 依赖与无版本组件；
              SCA 失败不阻断 SAST。AI 队列同步与 Nexus 私服默认关闭，可按需开启。
            </>
          }
        />

        <Form
          form={form}
          layout="vertical"
          disabled={loading}
          initialValues={SCA_RECOMMENDED_DEFAULTS}
        >
          <Collapse
            bordered={false}
            defaultActiveKey={['scan', 'nexus']}
            style={{ background: 'transparent', marginBottom: 16 }}
            items={[
              {
                key: 'scan',
                label: <Text strong>扫描行为</Text>,
                children: (
                  <Row gutter={[24, 0]}>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="scanEnabled"
                        label="启用 SCA 扫描"
                        valuePropName="checked"
                        extra="关闭后扫描任务将跳过组件漏洞检测阶段"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="failSoft"
                        label="失败时不中断任务"
                        valuePropName="checked"
                        extra="SCA 阶段出错时继续完成 SAST 等其他步骤"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="maxPackages"
                        label="最大组件数"
                        rules={[{ required: true, type: 'number', min: 1, max: 5000 }]}
                        extra="推荐 2000：开启「拉取依赖」后 node_modules/vendor 已安装组件常见上千；超出将截断"
                      >
                        <InputNumber min={1} max={5000} placeholder="2000" style={{ width: '100%' }} />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="jarUnpackMaxDepth"
                        label="JAR 嵌套解包层数"
                        rules={[{ required: true, type: 'number', min: 1, max: 10 }]}
                        extra="递归扫描 BOOT-INF/lib、WEB-INF/lib 等内嵌 JAR；推荐 3 层"
                      >
                        <InputNumber min={1} max={10} placeholder="3" style={{ width: '100%' }} />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="includeTestScope"
                        label="包含 test 依赖"
                        valuePropName="checked"
                        extra="是否扫描 test scope 的依赖（各生态 test/dev 作用域）"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="requireResolvedVersion"
                        label="要求可靠版本号"
                        valuePropName="checked"
                        extra="跳过无法解析确切版本的组件"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="reachabilityEnabled"
                        label="可达性分析"
                        valuePropName="checked"
                        extra="推荐开启：结合调用图优先处理可达漏洞（需已构建调用图）"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={12}>
                      <Form.Item
                        name="syncToAiQueue"
                        label="同步到 AI 审计队列"
                        valuePropName="checked"
                        extra="将 SCA 漏洞写入统一漏洞表供 AI 批量审计"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                  </Row>
                ),
              },
              {
                key: 'syft',
                label: <Text strong>Syft SBOM 补充</Text>,
                children: (
                  <Row gutter={[24, 0]}>
                    <Col xs={24} md={8}>
                      <Form.Item
                        name="syftEnabled"
                        label="启用 Syft CLI"
                        valuePropName="checked"
                        extra="需服务器安装 Anchore Syft；与静态解析结果合并"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={8}>
                      <Form.Item
                        name="syftBinary"
                        label="Syft 命令"
                        rules={[{ required: true, message: '请输入 Syft 可执行文件路径' }]}
                        extra="默认 syft，或绝对路径如 /usr/local/bin/syft"
                      >
                        <Input placeholder="syft" />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={8}>
                      <Form.Item
                        name="syftTimeoutSeconds"
                        label="Syft 超时（秒）"
                        rules={[{ required: true, type: 'number', min: 30, max: 900 }]}
                      >
                        <InputNumber min={30} max={900} placeholder="180" style={{ width: '100%' }} />
                      </Form.Item>
                    </Col>
                  </Row>
                ),
              },
              {
                key: 'intel',
                label: <Text strong>漏洞情报匹配</Text>,
                children: (
                  <Row gutter={[24, 0]}>
                    <Col xs={24} md={8}>
                      <Form.Item
                        name="vulnIntelEnabled"
                        label="启用本地漏洞库"
                        valuePropName="checked"
                        extra="关闭后 SCA 将不查询本地 OSV 同步数据"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={8}>
                      <Form.Item
                        name="localFirst"
                        label="本地库优先"
                        valuePropName="checked"
                        extra="优先使用已同步的 10 大生态 OSV 本地数据（Maven/npm/PyPI/Packagist/Go/Rust/Ruby/NuGet/Pub/CocoaPods）"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                    <Col xs={24} md={8}>
                      <Form.Item
                        name="onlineFallback"
                        label="在线 OSV 回退"
                        valuePropName="checked"
                        extra="本地库优先；手工查询可开在线回退（本地未命中时查询 api.osv.dev）"
                      >
                        <Switch />
                      </Form.Item>
                    </Col>
                  </Row>
                ),
              },
              {
                key: 'nexus',
                label: <Text strong>Nexus 私服</Text>,
                children: (
                  <>
                    <Paragraph type="secondary" style={{ marginTop: 0 }}>
                      用于补全 parent/BOM 与无本地缓存的 Maven 坐标（含 Gradle platform）。仅拉取 POM，不执行完整构建。
                      兼容 Nexus Repository 2 / 3（Maven2 仓库格式）。
                    </Paragraph>
                    <Row gutter={[24, 0]}>
                      <Col xs={24} md={8}>
                        <Form.Item
                          name="nexusEnabled"
                          label="启用 Nexus 补全"
                          valuePropName="checked"
                          extra="关闭时行为与现网一致，仅少私服补全"
                        >
                          <Switch />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={8}>
                        <Form.Item
                          name="nexusVersion"
                          label="Nexus 版本"
                          rules={[{ required: true, message: '请选择版本' }]}
                          extra="AUTO 先探测 NX3，失败再试 NX2"
                        >
                          <Select
                            options={[
                              { value: 'AUTO', label: 'AUTO（自动探测）' },
                              { value: 'NEXUS3', label: 'Nexus 3' },
                              { value: 'NEXUS2', label: 'Nexus 2' },
                            ]}
                          />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={8}>
                        <Form.Item
                          name="nexusTimeoutSeconds"
                          label="超时（秒）"
                          rules={[{ required: true, type: 'number', min: 3, max: 120 }]}
                        >
                          <InputNumber min={3} max={120} placeholder="15" style={{ width: '100%' }} />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={12}>
                        <Form.Item
                          name="nexusBaseUrl"
                          label="Base URL"
                          rules={
                            nexusEnabledWatch
                              ? [{ required: true, message: '启用时请填写 Base URL' }]
                              : []
                          }
                          extra="例如 http://nexus.example.com:8081"
                        >
                          <Input placeholder="http://nexus.example.com:8081" />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={12}>
                        <Form.Item
                          name="nexusRepository"
                          label="Maven 仓库名"
                          rules={
                            nexusEnabledWatch
                              ? [{ required: true, message: '启用时请填写仓库名' }]
                              : []
                          }
                          extra="Maven2 格式仓库，如 maven-public"
                        >
                          <Input placeholder="maven-public" />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={12}>
                        <Form.Item name="nexusUsername" label="用户名（可选）">
                          <Input placeholder="Basic Auth 用户名" autoComplete="off" />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={12}>
                        <Form.Item
                          name="nexusPassword"
                          label={nexusPasswordConfigured ? '密码（留空保持原值）' : '密码（可选）'}
                          extra={
                            nexusPasswordConfigured
                              ? '已保存密码；留空则不修改'
                              : '使用 Basic Auth 时填写'
                          }
                        >
                          <Input.Password
                            placeholder={nexusPasswordConfigured ? '留空保持原密码' : '可选'}
                            autoComplete="new-password"
                          />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={12}>
                        <Form.Item
                          name="nexusNpmRepository"
                          label="npm 仓库名（可选）"
                          extra="依赖拉取使用的 npm 代理仓库，如 npm-proxy；留空走 npm 官方源或服务端配置"
                        >
                          <Input placeholder="npm-proxy" />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={12}>
                        <Form.Item
                          name="nexusGoRepository"
                          label="Go 仓库名（可选）"
                          extra="依赖拉取使用的 Go 代理仓库，如 go-proxy；留空走 GOPROXY 默认值或服务端配置"
                        >
                          <Input placeholder="go-proxy" />
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={12}>
                        <Form.Item
                          name="nexusComposerRepository"
                          label="Composer 仓库名（可选）"
                          extra="依赖拉取使用的 Composer 代理仓库，如 composer-proxy；留空走 Packagist 或服务端配置"
                        >
                          <Input placeholder="composer-proxy" />
                        </Form.Item>
                      </Col>
                    </Row>
                    <Button
                      onClick={() => void handleTestNexus()}
                      loading={testingNexus}
                      disabled={loading || saving || resetting}
                    >
                      测试连接
                    </Button>
                  </>
                ),
              },
            ]}
          />

          <Space wrap>
            <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={() => void handleSave()}>
              保存设置
            </Button>
            <Popconfirm
              title="恢复推荐默认？"
              description="将覆盖当前表单中的 SCA 配置并立即生效。"
              onConfirm={() => void handleResetDefaults()}
              okText="恢复"
              cancelText="取消"
            >
              <Button icon={<ReloadOutlined />} loading={resetting} disabled={loading || saving}>
                恢复推荐默认
              </Button>
            </Popconfirm>
            <Button onClick={() => void loadSettings()} disabled={loading || saving || resetting}>
              重新加载
            </Button>
          </Space>
        </Form>
      </Card>

      <Collapse
        bordered={false}
        defaultActiveKey={[]}
        style={{ background: 'transparent' }}
        items={[
          {
            key: 'vuln-db',
            label: (
              <Text strong>
                <DatabaseOutlined style={{ marginRight: 8 }} />
                本地漏洞库 / 同步 / 导入 / 历史
              </Text>
            ),
            children: (
              <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <Card
        loading={loading}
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
        {intelStale && !freshnessAlert && (
          <HoverExpandAlert
            type="warning"
            style={{ marginBottom: 16 }}
            message="本地漏洞库可能已过期"
            description="建议在本页执行同步，以保证 SCA 匹配准确性。"
          />
        )}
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
            ),
          },
        ]}
      />
    </Space>
  );
};

export default ScaSettingsPanel;
