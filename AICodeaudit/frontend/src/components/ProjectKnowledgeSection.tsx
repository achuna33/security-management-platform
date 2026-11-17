/**
 * 项目知识库只读区块——项目配置页专用（工作流 C6）。
 *
 * 展示 project_knowledge 表的架构事实条目（确定性提取的鉴权控制汇总 + 批次蒸馏的
 * 审计观察），这些事实会作为背景段注入后续缺陷审计 prompt（事实不裁决，冲突以
 * 调用链为准）。本区块只读，知识的写入方为扫描提取与批次末蒸馏，无人工编辑入口。
 * GET /api/ai-audit/knowledge?projectId=
 */
import React, { useCallback, useEffect, useState } from 'react';
import { Badge, Empty, List, Space, Tag, Typography } from 'antd';
import { get } from '../utils/api';

const { Text } = Typography;

type KnowledgeItem = {
  id: number;
  kind?: string;
  title?: string;
  content?: string;
  origin?: string;
  status?: string;
  updatedAt?: string;
};

type KnowledgeResponse = {
  available: boolean;
  items: KnowledgeItem[];
  total: number;
};

const KIND_LABEL: Record<string, string> = {
  AUTHZ_CONTROL: '鉴权控制',
  ARCH_FACT: '架构事实',
  PATTERN_OBSERVATION: '模式观察',
};

const ORIGIN_LABEL: Record<string, string> = {
  DETERMINISTIC: '确定性提取',
  AGENT_DISTILL: '批次蒸馏',
  HUMAN: '人工维护',
};

const ProjectKnowledgeSection: React.FC<{ projectId: string }> = ({ projectId }) => {
  const [data, setData] = useState<KnowledgeResponse | null>(null);

  const fetchKnowledge = useCallback(async () => {
    if (!projectId) return;
    try {
      const r = await get<KnowledgeResponse>(`/api/ai-audit/knowledge?projectId=${projectId}`);
      setData(r as KnowledgeResponse);
    } catch {
      setData(null);
    }
  }, [projectId]);

  useEffect(() => {
    fetchKnowledge();
  }, [fetchKnowledge]);

  const items = data?.items ?? [];

  return (
    <div>
      <Space size={14} wrap style={{ marginBottom: 12 }}>
        <Badge
          status={items.length > 0 ? 'success' : 'default'}
          text={items.length > 0 ? `已沉淀 ${items.length} 条` : '暂无知识'}
        />
        {!data?.available && <Tag>后端未装配知识服务</Tag>}
      </Space>

      <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 12 }}>
        扫描提取与批次审计沉淀的项目架构事实（鉴权层级、数据取值模式、已验证防护），
        将作为背景注入后续漏洞审计；知识只描述「是什么/在哪」，不参与裁决，
        与调用链证据冲突时以调用链为准。
      </Text>

      {items.length === 0 ? (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description="完成一次扫描或批量审计后，这里会出现自动沉淀的项目事实"
        />
      ) : (
        <List
          size="small"
          dataSource={items}
          rowKey={(item) => String(item.id)}
          renderItem={(item) => (
            <List.Item>
              <List.Item.Meta
                title={
                  <Space size={6} wrap>
                    <span>{item.title}</span>
                    {item.kind && <Tag>{KIND_LABEL[item.kind] ?? item.kind}</Tag>}
                    {item.origin && <Tag color={item.origin === 'AGENT_DISTILL' ? 'purple' : 'blue'}>
                      {ORIGIN_LABEL[item.origin] ?? item.origin}
                    </Tag>}
                    {item.status === 'STALE' && <Tag color="orange">已失效（源文件变更）</Tag>}
                  </Space>
                }
                description={
                  <Text type="secondary" style={{ fontSize: 12 }}>
                    {item.content}
                    {item.updatedAt ? `　·　${String(item.updatedAt).slice(0, 16)}` : ''}
                  </Text>
                }
              />
            </List.Item>
          )}
        />
      )}
    </div>
  );
};

export default ProjectKnowledgeSection;
