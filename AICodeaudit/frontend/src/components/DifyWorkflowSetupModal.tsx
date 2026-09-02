import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Modal, Select, Space, Typography, message } from 'antd';
import { RobotOutlined } from '@ant-design/icons';
import { get, post, put } from '../utils/api';

const { Text } = Typography;

export type WorkflowReadiness = {
  projectId?: number;
  ready?: boolean;
  hasApiKey?: boolean;
  hasAuditModel?: boolean;
  needsConfig?: boolean;
  needsEnsure?: boolean;
  llmModelAudit?: string;
  llmModelRag?: string;
  message?: string;
  success?: boolean;
  created?: boolean;
};

type ModelOption = { value: string; label: string; provider?: string };

type ModelConfig = {
  llmModelRag: string;
  llmModelAudit: string;
  llmModelAuditProvider?: string;
  llmModelRagProvider?: string;
  embeddingModel: string;
  embeddingProvider: string;
};

type Props = {
  open: boolean;
  projectId: string | number | null;
  /** 漏洞名称，用于标题提示 */
  defectName?: string | null;
  onCancel: () => void;
  /** 模型已保存且工作流就绪后回调（可继续发起审计） */
  onReady: (config: { llmModelAudit: string; llmModelRag: string }) => void;
};

/**
 * 单漏洞审计前模型设置：始终可选择/更换代码审计模型；
 * 若项目尚无 Dify 工作流，确认时一并创建。
 */
const DifyWorkflowSetupModal: React.FC<Props> = ({
  open,
  projectId,
  defectName,
  onCancel,
  onReady,
}) => {
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [readiness, setReadiness] = useState<WorkflowReadiness | null>(null);
  const [modelConfig, setModelConfig] = useState<ModelConfig>({
    llmModelRag: '',
    llmModelAudit: '',
    llmModelAuditProvider: '',
    llmModelRagProvider: '',
    embeddingModel: '',
    embeddingProvider: '',
  });
  const [llmOptions, setLlmOptions] = useState<ModelOption[]>([]);
  const [modelsLoading, setModelsLoading] = useState(false);

  const load = useCallback(async () => {
    if (!projectId) return;
    setLoading(true);
    try {
      const [ready, cfg, models] = await Promise.all([
        get<WorkflowReadiness>(
          `/api/ai-audit/workflow/readiness?projectId=${encodeURIComponent(String(projectId))}`
        ),
        get<ModelConfig>('/api/ai-audit/model-config').catch(() => null),
        get<ModelOption[]>('/api/ai-audit/model-config/models?type=llm').catch(() => []),
      ]);
      setReadiness(ready);
      if (cfg) {
        setModelConfig({
          llmModelRag: cfg.llmModelRag || '',
          llmModelAudit: cfg.llmModelAudit || ready.llmModelAudit || '',
          llmModelAuditProvider: cfg.llmModelAuditProvider || '',
          llmModelRagProvider: cfg.llmModelRagProvider || '',
          embeddingModel: cfg.embeddingModel || '',
          embeddingProvider: cfg.embeddingProvider || '',
        });
      } else if (ready.llmModelAudit) {
        setModelConfig((prev) => ({ ...prev, llmModelAudit: ready.llmModelAudit || '' }));
      }
      setLlmOptions(Array.isArray(models) ? models : []);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载模型配置失败');
    } finally {
      setLoading(false);
      setModelsLoading(false);
    }
  }, [projectId]);

  useEffect(() => {
    if (!open) return;
    setModelsLoading(true);
    void load();
  }, [open, load]);

  useEffect(() => {
    if (!llmOptions.length) return;
    setModelConfig((prev) => {
      const auditProvider =
        prev.llmModelAuditProvider?.trim() ||
        llmOptions.find((item) => item.value === prev.llmModelAudit)?.provider ||
        '';
      const ragProvider =
        prev.llmModelRagProvider?.trim() ||
        llmOptions.find((item) => item.value === prev.llmModelRag)?.provider ||
        '';
      if (auditProvider === prev.llmModelAuditProvider && ragProvider === prev.llmModelRagProvider) {
        return prev;
      }
      return { ...prev, llmModelAuditProvider: auditProvider, llmModelRagProvider: ragProvider };
    });
  }, [llmOptions]);

  const needsWorkflowCreate = Boolean(readiness && !readiness.ready);

  const handleConfirm = async () => {
    if (!projectId) return;
    if (!modelConfig.llmModelAudit?.trim()) {
      message.warning('请先选择代码审计模型');
      return;
    }
    setSaving(true);
    try {
      await put('/api/ai-audit/model-config', {
        llmModelRag: modelConfig.llmModelRag || '',
        llmModelAudit: modelConfig.llmModelAudit.trim(),
        embeddingModel: modelConfig.embeddingModel || '',
        embeddingProvider: modelConfig.embeddingProvider || '',
      });

      // 无论工作流是否已就绪，都带模型参数调 ensure 强制同步：
      // 否则项目已有工作流时换模型只保存配置，Dify 端仍是旧模型
      const ensureParams = new URLSearchParams({
        projectId: String(projectId),
        llmModelAudit: modelConfig.llmModelAudit.trim(),
      });
      if (modelConfig.llmModelAuditProvider?.trim()) {
        ensureParams.set('llmModelAuditProvider', modelConfig.llmModelAuditProvider.trim());
      }
      if (modelConfig.llmModelRag?.trim()) {
        ensureParams.set('llmModelRag', modelConfig.llmModelRag.trim());
      }
      if (modelConfig.llmModelRagProvider?.trim()) {
        ensureParams.set('llmModelRagProvider', modelConfig.llmModelRagProvider.trim());
      }
      const result = await post<WorkflowReadiness>(
        `/api/ai-audit/workflow/ensure?${ensureParams.toString()}`,
        {}
      );
      setReadiness(result);
      const ready = Boolean(result.success || result.ready);
      if (!ready) {
        message.error(result.message || '创建/同步工作流失败');
        return;
      }
      message.success(
        result.created
          ? '已保存模型并创建项目 Dify 工作流'
          : readiness?.ready
            ? '已保存模型并同步到项目 Dify 工作流'
            : '模型已保存，工作流已就绪',
      );

      onReady({
        llmModelAudit: modelConfig.llmModelAudit.trim(),
        llmModelRag: modelConfig.llmModelRag || '',
      });
    } catch (err) {
      message.error(err instanceof Error ? err.message : '保存模型配置失败');
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title={
        <Space>
          <RobotOutlined />
          <span>单漏洞 AI 审计 · 模型设置</span>
        </Space>
      }
      open={open}
      onCancel={onCancel}
      destroyOnClose
      maskClosable={!saving}
      footer={[
        <Button key="cancel" onClick={onCancel} disabled={saving}>
          取消
        </Button>,
        <Button key="ok" type="primary" loading={saving || loading} onClick={() => void handleConfirm()}>
          {needsWorkflowCreate ? '保存并开始审计' : '使用此模型开始审计'}
        </Button>,
      ]}
    >
      <Space direction="vertical" size="middle" style={{ width: '100%' }}>
        {defectName ? (
          <Text type="secondary" style={{ fontSize: 12 }}>
            目标漏洞：{defectName}
          </Text>
        ) : null}

        {needsWorkflowCreate ? (
          <Alert
            type="warning"
            showIcon
            message="项目尚未创建 Dify 审计工作流"
            description={
              readiness?.message ||
              '将使用下方所选模型创建项目工作流，然后开始本条漏洞审计。'
            }
          />
        ) : (
          <Alert
            type="info"
            showIcon
            message="可更换本次审计使用的模型"
            description="保存后将写入代码审计模型配置，并立即用于本条漏洞审计。"
          />
        )}

        <div>
          <Text strong style={{ display: 'block', marginBottom: 8 }}>
            代码审计模型 <Text type="danger">*</Text>
          </Text>
          <Select
            showSearch
            allowClear
            style={{ width: '100%' }}
            placeholder="选择 Dify 可用的 LLM 模型"
            loading={modelsLoading || loading}
            optionFilterProp="label"
            notFoundContent={modelsLoading ? '加载中…' : '未获取到模型，请检查 Dify 连接'}
            options={llmOptions}
            value={modelConfig.llmModelAudit || undefined}
            onChange={(v) => {
              const matched = llmOptions.find((item) => item.value === v);
              setModelConfig((p) => ({
                ...p,
                llmModelAudit: v ?? '',
                llmModelAuditProvider: matched?.provider || '',
              }));
            }}
          />
          <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 6 }}>
            写入 DIFY_LLM_MODEL_AUDIT，审计请求通过 llm_model 输入传给 Dify
          </Text>
        </div>

        <div>
          <Text strong style={{ display: 'block', marginBottom: 8 }}>
            RAG 生成模型（可选）
          </Text>
          <Select
            showSearch
            allowClear
            style={{ width: '100%' }}
            placeholder="可选，与审计模型独立"
            loading={modelsLoading || loading}
            optionFilterProp="label"
            options={llmOptions}
            value={modelConfig.llmModelRag || undefined}
            onChange={(v) => {
              const matched = llmOptions.find((item) => item.value === v);
              setModelConfig((p) => ({
                ...p,
                llmModelRag: v ?? '',
                llmModelRagProvider: matched?.provider || '',
              }));
            }}
          />
        </div>
      </Space>
    </Modal>
  );
};

export default DifyWorkflowSetupModal;
