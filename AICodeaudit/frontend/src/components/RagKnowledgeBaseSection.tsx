/**
 * 系统知识库（RAG）管理区块——项目配置页专用。
 *
 * TODO-090 配置收敛：知识库生命周期（创建/重建/删除）原先在 AI 审计工作台侧栏，
 * 且调用的 Dify 时代端点已在拆除中删除（恒 404）。现收敛到项目配置阶段，
 * 对接新的本地索引端点（纯本地分块 + 同源/哈希 embedding，无 LLM 依赖）：
 * GET  /api/ai-audit/rag/local/status
 * POST /api/ai-audit/rag/local/build?projectId=
 * DELETE /api/ai-audit/rag/local?projectId=
 *
 * 索引构建为异步任务，构建期间本区块轮询 status 展示阶段与进度。
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Badge, Button, Modal, Progress, Space, Tag, Typography, message as antdMessage } from 'antd';
import { DeleteOutlined, RedoOutlined, PlusOutlined } from '@ant-design/icons';
import { del, get, post } from '../utils/api';

const { Text } = Typography;

type RagLocalStatus = {
  exists: boolean;
  fileCount?: number;
  chunkCount?: number;
  updatedAt?: string;
  embeddingSource?: string;
  embeddingModel?: string;
  previewFileCount?: number;
  building?: boolean;
  buildStage?: string;
  buildMessage?: string;
  buildPercentage?: number;
  /** B6：索引可观测字段 */
  indexVersion?: number;
  excludedFileCount?: number;
  coverageByKind?: Record<string, number>;
  vectorCoverageRatio?: number;
};

export interface RagKnowledgeBaseSectionProps {
  projectId: string;
  projectName?: string;
}

const RagKnowledgeBaseSection: React.FC<RagKnowledgeBaseSectionProps> = ({ projectId }) => {
  const [status, setStatus] = useState<RagLocalStatus | null>(null);
  const [acting, setActing] = useState(false);
  const pollRef = useRef<number | null>(null);

  const stopPolling = useCallback(() => {
    if (pollRef.current != null) {
      window.clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);

  const fetchStatus = useCallback(async () => {
    if (!projectId) return;
    try {
      const s = await get<RagLocalStatus>(`/api/ai-audit/rag/local/status?projectId=${projectId}`);
      setStatus(s as RagLocalStatus);
      if (!s?.building) stopPolling();
    } catch {
      setStatus(null);
      stopPolling();
    }
  }, [projectId, stopPolling]);

  useEffect(() => {
    stopPolling();
    fetchStatus();
    return stopPolling;
  }, [fetchStatus, stopPolling]);

  // 状态里出现 building=true 时启动轮询（构建为后端异步任务）
  useEffect(() => {
    if (status?.building && pollRef.current == null) {
      pollRef.current = window.setInterval(fetchStatus, 2000);
    }
  }, [status?.building, fetchStatus]);

  const handleBuild = useCallback(async () => {
    if (!projectId || acting) return;
    setActing(true);
    try {
      const r = await post<{ started?: boolean; message?: string }>(
        `/api/ai-audit/rag/local/build?projectId=${projectId}`, {}
      );
      if (r?.started) {
        antdMessage.success('索引构建已启动（本地分块与向量化，不含模型生成）');
        setStatus((prev) => prev ? { ...prev, building: true, buildStage: 'starting', buildMessage: '已提交构建任务' } : prev);
      } else {
        antdMessage.info(r?.message || '构建任务未能启动');
      }
      fetchStatus();
    } catch (e) {
      console.error(e);
      antdMessage.error('发起索引构建失败');
    } finally {
      setActing(false);
    }
  }, [projectId, acting, fetchStatus]);

  const handleDelete = useCallback(() => {
    if (!projectId) return;
    Modal.confirm({
      title: '删除系统知识库？',
      content: '删除后本地索引将被清除，AI 审计对话与判定将不再检索到项目知识；可随时重新创建。',
      okText: '确认删除',
      okType: 'danger',
      cancelText: '取消',
      onOk: async () => {
        try {
          const r = await del<{ deleted?: boolean; message?: string }>(`/api/ai-audit/rag/local?projectId=${projectId}`);
          if (r?.deleted) {
            antdMessage.success('知识库索引已删除');
          } else if (r?.message) {
            antdMessage.warning(r.message);
          }
          fetchStatus();
        } catch (e) {
          console.error(e);
          antdMessage.error('删除知识库失败');
        }
      },
    });
  }, [projectId, fetchStatus]);

  const building = Boolean(status?.building);

  return (
    <div>
      <Space size={14} wrap style={{ marginBottom: 12 }}>
        <Badge
          status={building ? 'processing' : status?.exists ? 'success' : 'default'}
          text={building ? `构建中（${status?.buildPercentage ?? 0}%）` : status?.exists ? '已创建' : '未创建'}
        />
        {status?.exists && !building && (
          <>
            <Tag>文件 {status.fileCount ?? '—'}</Tag>
            <Tag>分块 {status.chunkCount ?? '—'}</Tag>
            {status.updatedAt && <Tag>更新 {String(status.updatedAt).slice(0, 10)}</Tag>}
            {status.embeddingModel && <Tag color="blue">向量 {status.embeddingModel}</Tag>}
            {status.indexVersion != null && status.indexVersion < 2 && (
              <Tag color="orange">旧版索引（重建可获得行号定位）</Tag>
            )}
            {status.indexVersion === 2 && <Tag color="green">v2 结构索引</Tag>}
            {status.vectorCoverageRatio != null && (
              <Tag>向量覆盖 {Math.round(status.vectorCoverageRatio * 100)}%</Tag>
            )}
            {!!status.excludedFileCount && status.excludedFileCount > 0 && (
              <Tag>排除文件 {status.excludedFileCount}</Tag>
            )}
            {status.coverageByKind && (
              <Tag>
                {Object.entries(status.coverageByKind)
                  .map(([kind, count]) => `${kind} ${count}`)
                  .join(' · ')}
              </Tag>
            )}
          </>
        )}
        {!status?.exists && !building && status?.previewFileCount != null && (
          <Tag>制品内可索引文件约 {status.previewFileCount} 个</Tag>
        )}
      </Space>

      <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 12 }}>
        从项目制品提取文本文件分块建立本地索引（关键词 + 同源 embedding，纯本地构建、不调用生成模型），
        供 AI 审计对话与漏洞判定检索项目知识。项目源码更新后建议重建索引。
      </Text>

      <Space size={8} wrap>
        <Button
          type={status?.exists ? 'default' : 'primary'}
          icon={status?.exists ? <RedoOutlined /> : <PlusOutlined />}
          loading={acting || building}
          onClick={handleBuild}
        >
          {status?.exists ? '重建索引' : '创建知识库'}
        </Button>
        <Button
          danger
          icon={<DeleteOutlined />}
          disabled={!status?.exists || building}
          onClick={handleDelete}
        >
          删除
        </Button>
      </Space>

      {building && (
        <div style={{ marginTop: 14 }}>
          <Progress percent={status?.buildPercentage ?? 0} size="small" status="active" />
          <div style={{ fontSize: 12, color: 'rgba(0,0,0,0.45)', marginTop: 4 }}>
            {status?.buildStage || 'starting'}
            {status?.buildMessage ? ` · ${status.buildMessage}` : ''}
          </div>
        </div>
      )}
    </div>
  );
};

export default RagKnowledgeBaseSection;
