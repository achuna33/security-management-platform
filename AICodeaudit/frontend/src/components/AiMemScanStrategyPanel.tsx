import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Descriptions, Space, Tag, Typography } from 'antd';
import HoverExpandAlert from './HoverExpandAlert';
import { ReloadOutlined, SettingOutlined } from '@ant-design/icons';
import { useNavigate } from 'react-router-dom';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';

const { Text } = Typography;

export interface AiMemSkillView {
  name: string;
  description?: string;
  location?: string;
}

export interface AiMemModelView {
  ready?: boolean;
  message?: string;
  source?: string;
  providerId?: string;
  protocol?: string;
  model?: string;
  endpoint?: string;
}

export interface AiMemStrategyView {
  engineLabel?: string;
  execution?: string;
  executionLabel?: string;
  skipCallGraph?: boolean;
  agentEnabled?: boolean;
  cliEnabled?: boolean;
  maxTurns?: number;
  maxFiles?: number;
  maxFileChars?: number;
  maxFindings?: number;
  tools?: string[];
  skills?: AiMemSkillView[];
  model?: AiMemModelView;
  notes?: string[];
}

interface StrategyResponse {
  success?: boolean;
  strategy?: AiMemStrategyView;
}

interface AiMemScanStrategyPanelProps {
  compact?: boolean;
}

const AiMemScanStrategyPanel: React.FC<AiMemScanStrategyPanelProps> = ({ compact }) => {
  const tokens = useThemeTokens();
  const navigate = useNavigate();
  const [strategy, setStrategy] = useState<AiMemStrategyView | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const resp = await get<StrategyResponse>('/api/analysis/ai-mem/strategy');
      setStrategy(resp.strategy ?? null);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : '加载 AI 扫描策略失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const model = strategy?.model;
  const skills = strategy?.skills ?? [];
  const packedSkills = skills.filter((item) => !String(item.location || '').includes('/builtin/'));
  const builtinCount = skills.length - packedSkills.length;

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: 12,
        padding: compact ? 12 : 16,
        borderRadius: tokens.radius.sm,
        border: `1px solid ${tokens.color.border.subtle}`,
        background: tokens.color.bg.muted || tokens.color.bg.surface,
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
        <Text strong>AI 技能引擎策略</Text>
        <Space>
          <Button size="small" icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
            刷新
          </Button>
          <Button
            size="small"
            type="link"
            icon={<SettingOutlined />}
            onClick={() => navigate('/settings?tab=skill-engine')}
          >
            模型设置
          </Button>
          <Button
            size="small"
            type="link"
            onClick={() => navigate('/settings?tab=ai-mem-docs')}
          >
            编辑文档
          </Button>
        </Space>
      </div>

      {error ? <Alert type="error" showIcon message={error} /> : null}

      {model && !model.ready ? (
        <HoverExpandAlert
          type="warning"
          message="技能引擎模型未就绪"
          description={model.message || '请先在设置中配置技能引擎模型（OpenAI 兼容 / DashScope / Anthropic 等），否则扫描会失败。'}
        />
      ) : null}

      <Descriptions size="small" bordered column={compact ? 1 : 2}>
        <Descriptions.Item label="执行方式">
          <Tag color="geekblue">{strategy?.executionLabel || 'Pi Agent'}</Tag>
        </Descriptions.Item>
        <Descriptions.Item label="调用图">
          {strategy?.skipCallGraph ? '跳过 Neo4j / 污点' : '构建'}
        </Descriptions.Item>
        <Descriptions.Item label="模型">
          {model?.ready
            ? `${model.protocol || ''} · ${model.model || '-'}（${model.source || 'SHARED'}）`
            : '未就绪'}
        </Descriptions.Item>
        <Descriptions.Item label="上限">
          {`${strategy?.maxTurns ?? '-'} 轮 / ${strategy?.maxFiles ?? '-'} 文件 / 每文件 ${strategy?.maxFileChars ?? '-'} 字 / 最多 ${strategy?.maxFindings ?? '-'} 条`}
        </Descriptions.Item>
        <Descriptions.Item label="工具" span={2}>
          {(strategy?.tools || []).map((tool) => (
            <Tag key={tool}>{tool}</Tag>
          ))}
        </Descriptions.Item>
        <Descriptions.Item label="Skill 目录" span={2}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {packedSkills.map((skill) => (
              <div key={skill.name}>
                <Text code>{skill.name}</Text>
                <Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>
                  {skill.description}
                </Text>
              </div>
            ))}
            {builtinCount > 0 ? (
              <Text type="secondary" style={{ fontSize: 12 }}>
                另有 {builtinCount} 条内置 YAML 技能（按语言按需 read /skills/builtin/...）
              </Text>
            ) : null}
          </div>
        </Descriptions.Item>
      </Descriptions>

      {(strategy?.notes || []).map((note) => (
        <Text key={note} type="secondary" style={{ fontSize: 12 }}>
          {note}
        </Text>
      ))}
    </div>
  );
};

export default AiMemScanStrategyPanel;
