import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Col,
  Collapse,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Row,
  Select,
  Space,
  Switch,
  Typography,
  message,
} from 'antd';
import { ApartmentOutlined, ReloadOutlined, SaveOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { get, post, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import type { VulnIntelStatus } from '../../contexts/VulnIntelSyncContext';
import { buildFreshnessAlert } from './vulnIntelShared';

const { Text, Paragraph } = Typography;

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

interface ScaSettingsPanelProps {
  /** 跳到「漏洞情报库」页（同步 / 导入 / 记录已从本页拆出） */
  onOpenIntelLibrary?: () => void;
}

const ScaSettingsPanel: React.FC<ScaSettingsPanelProps> = ({ onOpenIntelLibrary }) => {
  const tokens = useThemeTokens();
  const [form] = Form.useForm<ScaSettings>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [intelStatus, setIntelStatus] = useState<VulnIntelStatus | null>(null);
  const [nexusPasswordConfigured, setNexusPasswordConfigured] = useState(false);
  const [testingNexus, setTestingNexus] = useState(false);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const data = await get<ScaSettings>('/api/system/sca/settings');
      form.setFieldsValue({
        ...data,
        nexusPassword: '',
      });
      setNexusPasswordConfigured(Boolean(data.nexusPasswordConfigured));
      setIntelStatus(data.intelStatus ?? null);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载 SCA 设置失败');
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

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
      setIntelStatus(data.intelStatus ?? null);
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
      setIntelStatus(data.intelStatus ?? null);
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

  const nexusEnabledWatch = Form.useWatch('nexusEnabled', form);
  // 本地漏洞库的新鲜度只取 SCA 设置接口带回的状态；同步、导入、记录都在「漏洞情报库」页
  const intelFreshness = intelStatus ? buildFreshnessAlert(intelStatus, true) : null;

  return (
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
        SAST 调用图 JAR 解包层数请见「SAST 设置」；本地漏洞库的同步与导入请见「漏洞情报库」。
      </Paragraph>

      {intelFreshness && (
        <Alert
          style={{ marginBottom: 16 }}
          type={intelFreshness.type}
          showIcon
          message={`本地漏洞库：${intelFreshness.message}`}
          description="漏洞库过期会影响 SCA 匹配的准确性。同步、离线导入与更新记录在「漏洞情报库」页。"
          action={
            onOpenIntelLibrary ? (
              <Button size="small" onClick={onOpenIntelLibrary}>
                前往漏洞情报库
              </Button>
            ) : null
          }
        />
      )}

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
                <>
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
                  {onOpenIntelLibrary && (
                    <Button type="link" style={{ padding: 0 }} onClick={onOpenIntelLibrary}>
                      管理本地漏洞库（同步 / 导入 / 记录）
                    </Button>
                  )}
                </>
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
  );
};

export default ScaSettingsPanel;
