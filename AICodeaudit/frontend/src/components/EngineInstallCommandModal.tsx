import React, { useEffect, useMemo, useState } from 'react';
import { Alert, Button, Input, Modal, Select, Space, Tag, Typography, message } from 'antd';
import { CopyOutlined, ThunderboltOutlined } from '@ant-design/icons';
import {
  createInstallCommand,
  fetchInstallSettings,
  fetchInstallableEngines,
} from '../services/engineMonitor';
import type {
  CreateInstallCommandPayload,
  InstallCommandView,
  InstallSettings,
  InstallableEngine,
} from '../services/engineMonitor';
import { useThemeTokens } from '../hooks/useThemeTokens';

type Props = {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
};

const TTL_OPTIONS = [
  { value: 10, label: '10 分钟' },
  { value: 60, label: '1 小时' },
  { value: 1440, label: '24 小时' },
  { value: 10080, label: '7 天' },
];

/** 生成引擎安装命令：选引擎 → 生成一次性命令（复制到容器内执行）。 */
const EngineInstallCommandModal: React.FC<Props> = ({ open, onClose, onCreated }) => {
  const tokens = useThemeTokens();
  const { Text, Paragraph } = Typography;
  const [engines, setEngines] = useState<InstallableEngine[]>([]);
  const [settings, setSettings] = useState<InstallSettings | null>(null);
  const [engineCode, setEngineCode] = useState<string>('');
  const [serverBaseUrl, setServerBaseUrl] = useState<string>('');
  const [ttlMinutes, setTtlMinutes] = useState<number>(1440);
  const [portOverride, setPortOverride] = useState<string>('');
  const [creating, setCreating] = useState(false);
  const [result, setResult] = useState<InstallCommandView | null>(null);
  const [errorText, setErrorText] = useState('');

  useEffect(() => {
    if (!open) return;
    setResult(null);
    setErrorText('');
    fetchInstallableEngines()
      .then((list) => {
        setEngines(list);
        const firstReady = list.find((item) => item.packageReady);
        if (firstReady) setEngineCode(firstReady.engineCode);
      })
      .catch((error) => setErrorText(error instanceof Error ? error.message : '可安装引擎加载失败'));
    fetchInstallSettings()
      .then((config) => {
        setSettings(config);
        // 预填：配置覆盖 > 浏览器地址（容器可达地址常与浏览器不同，允许手改）
        setServerBaseUrl(config.advertisedBaseUrl || window.location.origin);
        if (config.tokenTtlMinutes) setTtlMinutes(config.tokenTtlMinutes);
      })
      .catch(() => setServerBaseUrl(window.location.origin));
  }, [open]);

  const selected = useMemo(
    () => engines.find((item) => item.engineCode === engineCode),
    [engines, engineCode],
  );

  const handleCreate = async () => {
    if (!engineCode) {
      message.warning('请选择引擎');
      return;
    }
    setCreating(true);
    setErrorText('');
    try {
      const payload: CreateInstallCommandPayload = {
        engineCode,
        serverBaseUrl: serverBaseUrl.trim() || undefined,
        ttlMinutes,
      };
      const port = Number.parseInt(portOverride, 10);
      if (Number.isFinite(port) && port > 0) payload.portOverride = port;
      const view = await createInstallCommand(payload);
      setResult(view);
      onCreated();
      message.success('安装命令已生成');
    } catch (error) {
      setErrorText(error instanceof Error ? error.message : '生成失败');
    } finally {
      setCreating(false);
    }
  };

  const copyCommand = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      message.success('已复制安装命令');
    } catch {
      message.warning('复制失败，请手动选择命令文本复制');
    }
  };

  return (
    <Modal
      title="生成引擎安装命令"
      open={open}
      onCancel={onClose}
      width={720}
      footer={
        result ? (
          <Button type="primary" onClick={onClose}>
            完成
          </Button>
        ) : (
          <Space>
            <Button onClick={onClose}>取消</Button>
            <Button
              type="primary"
              icon={<ThunderboltOutlined />}
              loading={creating}
              disabled={!engineCode}
              onClick={handleCreate}
            >
              生成命令
            </Button>
          </Space>
        )
      }
    >
      {errorText && <Alert type="error" showIcon style={{ marginBottom: 12 }} message={errorText} />}

      {result ? (
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          <Alert
            type="success"
            showIcon
            message={`已生成 ${result.engineName}（${result.engineCode}）的一次性安装命令`}
            description={`有效期至 ${result.expiresAt ? new Date(result.expiresAt).toLocaleString() : '—'}；命令一次性使用，安装成功后即失效。`}
          />
          <div
            className="data-mono"
            style={{
              padding: '10px 12px',
              background: 'rgba(127,127,127,0.08)',
              border: '1px solid rgba(127,127,127,0.35)',
              borderRadius: 6,
              wordBreak: 'break-all',
              fontSize: 12,
              lineHeight: 1.8,
            }}
          >
            {result.command}
          </div>
          <Button type="primary" icon={<CopyOutlined />} onClick={() => copyCommand(result.command || '')}>
            复制命令（在目标容器内执行）
          </Button>
          <Text type="secondary" style={{ fontSize: 12 }}>
            执行流程：容器内运行命令 → 自动从 Server 下载引擎安装包 → 校验并安装启动 → 心跳注册 → 安装结果回传记录。
            若容器未挂载 uploads 共享卷，实例仅纳管监控、不承接扫描任务。
          </Text>
        </Space>
      ) : (
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          <div>
            <Text strong>引擎</Text>
            <Select
              style={{ width: '100%', marginTop: 4 }}
              placeholder="选择要安装的引擎"
              value={engineCode || undefined}
              onChange={setEngineCode}
              options={engines.map((item) => ({
                value: item.engineCode,
                label: (
                  <Space size={6}>
                    <span>{`${item.engineName} (${item.engineCode})`}</span>
                    {item.packageReady ? (
                      <Tag color="green">包就绪 v{item.packageVersion}</Tag>
                    ) : (
                      <Tag color="red">安装包未就绪</Tag>
                    )}
                    {!item.workerTokenConfigured && <Tag color="orange">worker token 未配置</Tag>}
                  </Space>
                ),
                disabled: !item.packageReady,
              }))}
            />
            {selected && (
              <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 4 }}>
                运行时要求：{selected.runtimeLabel} · 默认端口 {selected.defaultPort}
                {!selected.dispatchEnabled && ' · 注意：编排侧该引擎 HTTP 派发未启用（analysis.*.worker 配置）'}
              </Text>
            )}
          </div>
          <div>
            <Text strong>Server 地址（容器可达）</Text>
            <Input
              style={{ marginTop: 4 }}
              value={serverBaseUrl}
              onChange={(event) => setServerBaseUrl(event.target.value)}
              placeholder="如 http://backend:8082 或 http://<宿主机IP>:8082"
            />
            <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 4 }}>
              预填自浏览器地址（{settings?.advertisedBaseUrl ? '配置覆盖' : 'window.location.origin'}）；
              容器内需能访问该地址，docker 网络内通常为 http://backend:8082。
            </Text>
          </div>
          <Space size={16}>
            <div>
              <Text strong>有效期</Text>
              <Select
                style={{ width: 160, marginTop: 4 }}
                value={ttlMinutes}
                onChange={setTtlMinutes}
                options={TTL_OPTIONS}
              />
            </div>
            <div>
              <Text strong>端口覆盖（可选）</Text>
              <Input
                style={{ width: 160, marginTop: 4 }}
                value={portOverride}
                onChange={(event) => setPortOverride(event.target.value.replace(/[^0-9]/g, ''))}
                placeholder={`默认 ${selected?.defaultPort ?? '—'}`}
              />
            </div>
          </Space>
          <Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 0 }}>
            每条命令生成独立 ID，安装结果（成功/失败、执行节点、共享卷可达性）自动回传并记录在案。
          </Paragraph>
        </Space>
      )}
    </Modal>
  );
};

export default EngineInstallCommandModal;
